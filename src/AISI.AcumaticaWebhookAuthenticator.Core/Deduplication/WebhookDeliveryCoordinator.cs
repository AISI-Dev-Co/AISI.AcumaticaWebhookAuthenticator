// Copyright (c) 2026 AISI Dev Co. Licensed under the MIT License.

using System;
using System.Threading;
using System.Threading.Tasks;
using AISI.AcumaticaWebhookAuthenticator.Authentication;

namespace AISI.AcumaticaWebhookAuthenticator.Deduplication
{
    public enum DeliveryExecutionOutcome
    {
        Succeeded = 1,
        Failed = 2,
        Duplicate = 3,
        SuspectedDuplicate = 4,
        InProgress = 5,
        HandlerReturnedError = 6,
    }

    public readonly struct DeliveryExecutionResult
    {
        public DeliveryExecutionResult(
            DeliveryExecutionOutcome outcome,
            DeduplicationKey? key,
            Exception? failure = null,
            bool failurePersisted = false)
        {
            Outcome = outcome;
            Key = key;
            Failure = failure;
            FailurePersisted = failurePersisted;
        }

        public DeliveryExecutionOutcome Outcome { get; }

        public DeduplicationKey? Key { get; }

        public Exception? Failure { get; }

        // Prevents returning 202 Accepted when persisting the retry row itself failed.
        public bool FailurePersisted { get; }
    }

    /// <summary>Coordinates deduplication claims, handler execution, failure capture, and duplicate recording.</summary>
    public sealed class WebhookDeliveryCoordinator
    {
        #region Construction and state
        private readonly IWebhookDeliveryStore _store;
        private readonly Func<DateTimeOffset> _utcNow;
        private readonly Action<string, Exception>? _onStoreError;

        public WebhookDeliveryCoordinator(
            IWebhookDeliveryStore store,
            Func<DateTimeOffset>? utcNow = null,
            Action<string, Exception>? onStoreError = null)
        {
            _store = store ?? throw new ArgumentNullException(nameof(store));
            _utcNow = utcNow ?? (() => DateTimeOffset.UtcNow);
            _onStoreError = onStoreError;
        }
        #endregion

        #region Execution
        // No ConfigureAwait(false) in here, so callers running under Acumatica keep tenant and PXTrace context across awaits.
        public async Task<DeliveryExecutionResult> ExecuteAsync(
            Guid webhookId,
            WebhookAuthContext authContext,
            DeduplicationOptions options,
            string handlerTypeName,
            string? traceIdentifier,
            string? contentType,
            Func<string?>? resolveHandlerKey,
            Func<CancellationToken, Task> processAsync,
            Func<int> getResponseStatusCode,
            CancellationToken cancellation)
        {
            if (authContext is null)
            {
                throw new ArgumentNullException(nameof(authContext));
            }

            if (options is null)
            {
                throw new ArgumentNullException(nameof(options));
            }

            if (processAsync is null)
            {
                throw new ArgumentNullException(nameof(processAsync));
            }

            if (getResponseStatusCode is null)
            {
                throw new ArgumentNullException(nameof(getResponseStatusCode));
            }

            string? handlerKey;
            try
            {
                handlerKey = resolveHandlerKey?.Invoke();
            }
            catch (Exception failure)
            {
                bool saved = TrySaveUnkeyedFailure(
                    webhookId,
                    authContext,
                    handlerTypeName,
                    traceIdentifier,
                    contentType,
                    failure);
                return new DeliveryExecutionResult(DeliveryExecutionOutcome.Failed, null, failure, saved);
            }

            DeduplicationKey? key = DeduplicationKey.Resolve(authContext, options, handlerKey);

            if (key is null)
            {
                return await ExecuteWithoutDeduplicationAsync(
                    webhookId,
                    authContext,
                    handlerTypeName,
                    traceIdentifier,
                    contentType,
                    processAsync,
                    cancellation);
            }

            DeliveryClaimResult claim = _store.TryClaim(new DeliveryClaimRequest(
                webhookId,
                key,
                authContext.ReceivedOn,
                options.ProcessingLease,
                handlerTypeName,
                traceIdentifier,
                authContext.Method,
                contentType,
                authContext.Body));

            if (claim.Outcome == DeliveryClaimOutcome.InProgress)
            {
                return new DeliveryExecutionResult(DeliveryExecutionOutcome.InProgress, key);
            }

            if (claim.Outcome == DeliveryClaimOutcome.AlreadyCompleted)
            {
                DeliveryStatus duplicateStatus = key.IsExplicitId
                    ? DeliveryStatus.Duplicate
                    : DeliveryStatus.SuspectedDuplicate;

                // Keep the verified body on both Duplicate and SuspectedDuplicate so a misconfigured ID header never loses payloads.
                TryStoreOperation(
                    "recording duplicate delivery",
                    () => _store.RecordDuplicate(new DuplicateDeliveryRecord(
                        webhookId,
                        key,
                        duplicateStatus,
                        claim.DeliveryId,
                        authContext.ReceivedOn,
                        handlerTypeName,
                        traceIdentifier,
                        authContext.Method,
                        contentType,
                        authContext.Body)));

                DeliveryExecutionOutcome outcome = key.IsExplicitId
                    ? DeliveryExecutionOutcome.Duplicate
                    : DeliveryExecutionOutcome.SuspectedDuplicate;

                return new DeliveryExecutionResult(outcome, key);
            }

            try
            {
                await processAsync(cancellation);
            }
            catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
            {
                TryStoreOperation(
                    "releasing cancelled claim",
                    () => _store.ReleaseClaim(new DeliveryRelease(
                        webhookId,
                        key.KeyHash,
                        claim.ClaimToken,
                        claim.DeliveryId,
                        claim.ReclaimedPending)));
                throw;
            }
            catch (Exception failure)
            {
                bool persisted = TryStoreOperation(
                    "recording delivery failure",
                    () => _store.CompleteFailure(new DeliveryFailure(
                        webhookId,
                        key.KeyHash,
                        claim.ClaimToken,
                        claim.DeliveryId,
                        _utcNow(),
                        traceIdentifier,
                        failure.Message,
                        authContext.Body)));

                return new DeliveryExecutionResult(DeliveryExecutionOutcome.Failed, key, failure, persisted);
            }

            int statusCode = getResponseStatusCode();
            if (statusCode >= 400)
            {
                // A handler that explicitly wrote an error status without throwing expects the sender to retry.
                TryStoreOperation(
                    "releasing claim after error status",
                    () => _store.ReleaseClaim(new DeliveryRelease(
                        webhookId,
                        key.KeyHash,
                        claim.ClaimToken,
                        claim.DeliveryId,
                        claim.ReclaimedPending)));

                return new DeliveryExecutionResult(DeliveryExecutionOutcome.HandlerReturnedError, key);
            }

            TryStoreOperation(
                "completing delivery",
                () => _store.CompleteSuccess(new DeliveryCompletion(
                    webhookId,
                    key.KeyHash,
                    claim.ClaimToken,
                    claim.DeliveryId,
                    _utcNow(),
                    key.Window)));

            return new DeliveryExecutionResult(DeliveryExecutionOutcome.Succeeded, key);
        }
        #endregion

        #region Internals
        private async Task<DeliveryExecutionResult> ExecuteWithoutDeduplicationAsync(
            Guid webhookId,
            WebhookAuthContext authContext,
            string handlerTypeName,
            string? traceIdentifier,
            string? contentType,
            Func<CancellationToken, Task> processAsync,
            CancellationToken cancellation)
        {
            try
            {
                await processAsync(cancellation);
                return new DeliveryExecutionResult(DeliveryExecutionOutcome.Succeeded, null);
            }
            catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception failure)
            {
                bool saved = TrySaveUnkeyedFailure(
                    webhookId,
                    authContext,
                    handlerTypeName,
                    traceIdentifier,
                    contentType,
                    failure);
                return new DeliveryExecutionResult(DeliveryExecutionOutcome.Failed, null, failure, saved);
            }
        }

        private bool TrySaveUnkeyedFailure(
            Guid webhookId,
            WebhookAuthContext authContext,
            string handlerTypeName,
            string? traceIdentifier,
            string? contentType,
            Exception failure)
        {
            return TryStoreOperation(
                "saving unkeyed retry row",
                () => _store.SaveUnkeyedFailure(new UnkeyedFailureRecord(
                    webhookId,
                    authContext.ReceivedOn,
                    handlerTypeName,
                    traceIdentifier,
                    authContext.Method,
                    contentType,
                    authContext.Body,
                    failure.Message)));
        }

        private bool TryStoreOperation(string operation, Action action)
        {
            try
            {
                action();
                return true;
            }
            catch (Exception failure)
            {
                _onStoreError?.Invoke(operation, failure);
                return false;
            }
        }
        #endregion
    }
}
