// Copyright (c) 2026 AISI Dev Co. Licensed under the MIT License.

using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using AISI.AcumaticaWebhookAuthenticator.Acumatica.DAC;
using AISI.AcumaticaWebhookAuthenticator.Deduplication;
using PX.Data;
using PX.Data.BQL;
using PX.Data.BQL.Fluent;

namespace AISI.AcumaticaWebhookAuthenticator.Acumatica
{
    /// <summary>Webhook Retries screen (AS301010), which inspects deliveries and replays failed or duplicate bodies.</summary>
    public class AISIWebhookRetryProc : PXGraph<AISIWebhookRetryProc>
    {
        #region Selects
        public PXFilter<AISIWebhookRetryFilter> Filter = null!;

        public SelectFrom<AISIWebhookRetry>
            .Where<
                Brackets<AISIWebhookRetryFilter.status.FromCurrent.IsEqual<AISIWebhookRetryFilter.statusAll>
                    .Or<Brackets<AISIWebhookRetryFilter.status.FromCurrent.IsNull
                        .And<AISIWebhookRetry.status.IsEqual<AISIWebhookRetry.statusPending>>>>
                    .Or<AISIWebhookRetry.status.IsEqual<AISIWebhookRetryFilter.status.FromCurrent>>>
                .And<Brackets<AISIWebhookRetryFilter.webHookID.FromCurrent.IsNull
                    .Or<AISIWebhookRetry.webHookID.IsEqual<AISIWebhookRetryFilter.webHookID.FromCurrent>>>>>
            .OrderBy<AISIWebhookRetry.receivedOn.Asc>
            .ProcessingView.FilteredBy<AISIWebhookRetryFilter> Retries = null!;
        #endregion

        #region Actions
        public PXCancel<AISIWebhookRetryFilter> Cancel = null!;

        public PXAction<AISIWebhookRetryFilter> Discard = null!;

        // Modern UI shows a custom action only when it is placed on the main toolbar explicitly.
        [PXButton(CommitChanges = true, DisplayOnMainToolbar = true)]
        // Update rather than Delete rights, because a processing view disallows deletes on its cache and would disable the button.
        [PXUIField(DisplayName = "Discard", MapEnableRights = PXCacheRights.Update, MapViewRights = PXCacheRights.Update)]
        protected virtual IEnumerable discard(PXAdapter adapter)
        {
            List<int> selected = Retries.Cache.Cached
                .Cast<AISIWebhookRetry>()
                .Where(row => row.Selected == true && row.RetryID is int && IsActionableStatus(row.Status))
                .Select(row => row.RetryID!.Value)
                .ToList();

            if (selected.Count == 0)
            {
                throw new PXException(Messages.SelectRetriesFirst);
            }

            if (Retries.Ask(Messages.DiscardConfirm, MessageButtons.YesNo) != WebDialogResult.Yes)
            {
                return adapter.Get();
            }

            AISIWebhookRetryStore.Discard(selected);

            Retries.Cache.Clear();
            Retries.Cache.ClearQueryCache();
            return adapter.Get();
        }
        #endregion

        #region Constructors
        public AISIWebhookRetryProc()
        {
            Retries.SetProcessCaption("Retry");
            Retries.SetProcessAllCaption("Retry All");
            Retries.SetAsyncProcessDelegate(RetryPending);
        }
        #endregion

        #region Events
        protected virtual void _(Events.RowSelected<AISIWebhookRetryFilter> e)
        {
            string status = e.Row?.Status ?? AISIWebhookRetry.StatusPending;
            bool isPending = string.Equals(status, AISIWebhookRetry.StatusPending, StringComparison.Ordinal);
            bool isAll = string.Equals(status, AISIWebhookRetryFilter.StatusAll, StringComparison.Ordinal);
            bool actionable = isAll || IsActionableStatus(status);

            Retries.SetProcessEnabled(actionable);
            // Retry All stays disabled outside Needs Processing so duplicates or crashed rows are never bulk-replayed by accident.
            Retries.SetProcessAllEnabled(isPending);
            Discard.SetEnabled(actionable);
        }
        #endregion

        #region Methods
        // Ticking rows to retry is not a document edit, so the screen must not prompt to save.
        public override bool IsDirty => false;

        /// <summary>Replays each selected row and reports its outcome on the processing screen.</summary>
        public static async Task RetryPending(List<AISIWebhookRetry> rows, CancellationToken cancellation)
        {
            foreach (AISIWebhookRetry row in rows)
            {
                cancellation.ThrowIfCancellationRequested();
                PXProcessing.SetCurrentItem(row);

                try
                {
                    await ReplayAsync(row, cancellation);
                    PXProcessing.SetProcessed();
                }
                catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception failure)
                {
                    PXProcessing.SetError(failure);
                }
            }
        }

        /// <summary>Runs a stored body through its original handler without authenticating again, then records the attempt on the row.</summary>
        public static async Task ReplayAsync(AISIWebhookRetry row, CancellationToken cancellation)
        {
            if (row is null)
            {
                throw new ArgumentNullException(nameof(row));
            }

            int retryId = row.RetryID!.Value;

            // Re-read so a row discarded, retried, or currently running elsewhere is never replayed concurrently.
            AISIWebhookRetry? current = PXGraph.CreateInstance<AISIWebhookRetryStore>().FindCurrent(retryId);
            if (current is null)
            {
                throw new PXException(Messages.RetryMissing, retryId);
            }

            string status = current.Status ?? string.Empty;
            if (!IsActionableStatus(status))
            {
                throw new PXException(Messages.RetryNotPending, retryId);
            }

            bool isPending = string.Equals(status, AISIWebhookRetry.StatusPending, StringComparison.Ordinal);
            bool isProcessing = string.Equals(status, AISIWebhookRetry.StatusProcessing, StringComparison.Ordinal);

            AuthenticatedWebhookHandlerBase handler = CreateHandler(current.HandlerType);

            bool hasDedupClaim = false;
            Guid dedupClaimToken = Guid.Empty;
            TimeSpan dedupWindow = TimeSpan.Zero;

            // Only original deliveries own an AISIWebhookDedup row; rows born as duplicates never alter the original's entry.
            bool ownsDedupEntry =
                current.OriginalRetryID is null &&
                current.WebHookID.HasValue &&
                !string.IsNullOrEmpty(current.KeyHash);

            if ((isPending || isProcessing) && ownsDedupEntry)
            {
                DeduplicationOptions policy = ErpDeduplicationPolicyProvider.GetPolicy(current.WebHookID!.Value);
                AISIWebhookDeliveryStore.ManualReplayClaim claim = AISIWebhookDeliveryStore.TryClaimDedupForManualReplay(
                    current.WebHookID.Value,
                    current.KeyHash!,
                    current.KeySource,
                    current.DeduplicationKey,
                    retryId,
                    policy);

                if (claim.IsInProgress)
                {
                    throw new PXException(Messages.RetryInProgress, retryId);
                }

                if (!claim.IsAcquired)
                {
                    throw new PXException(Messages.RetryNotPending, retryId);
                }

                hasDedupClaim = true;
                dedupClaimToken = claim.ClaimToken;
                dedupWindow = claim.Window;
            }

            if (isProcessing)
            {
                if (!hasDedupClaim)
                {
                    TimeSpan lease = TimeSpan.FromMinutes(DeduplicationOptions.DefaultProcessingLeaseMinutes);
                    if (!AISIWebhookRetryStore.TryClaimStaleProcessingWithoutDedup(retryId, lease))
                    {
                        throw new PXException(Messages.RetryInProgress, retryId);
                    }
                }
            }
            else if (!AISIWebhookRetryStore.TryTransitionStatus(retryId, status, AISIWebhookRetry.StatusProcessing))
            {
                if (hasDedupClaim)
                {
                    AISIWebhookDeliveryStore.RevertManualReplayToPending(current.WebHookID!.Value, current.KeyHash!, dedupClaimToken);
                }

                AISIWebhookRetry? raced = PXGraph.CreateInstance<AISIWebhookRetryStore>().FindCurrent(retryId);
                if (string.Equals(raced?.Status, AISIWebhookRetry.StatusProcessing, StringComparison.Ordinal))
                {
                    throw new PXException(Messages.RetryInProgress, retryId);
                }

                throw new PXException(Messages.RetryNotPending, retryId);
            }

            // A reclaimed Processing row becomes Needs Processing if cancelled, so it moves into the standard failure queue cleanly.
            string cancelRevertStatus = isProcessing ? AISIWebhookRetry.StatusPending : status;

            byte[] body = current.Body ?? Array.Empty<byte>();
            ReplayWebhookContext replay = new ReplayWebhookContext(
                current.WebHookID!.Value,
                body,
                current.Method,
                current.ContentType,
                current.TraceIdentifier);

            try
            {
                await handler.ReplayAsync(replay, body, cancellation);

                if (replay.Response.StatusCode >= 400)
                {
                    throw new PXException(Messages.RetryReturnedErrorStatus, replay.Response.StatusCode);
                }
            }
            catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
            {
                AISIWebhookRetryStore.RevertStatus(retryId, cancelRevertStatus);
                if (hasDedupClaim)
                {
                    AISIWebhookDeliveryStore.RevertManualReplayToPending(current.WebHookID!.Value, current.KeyHash!, dedupClaimToken);
                }

                throw;
            }
            catch (Exception failure)
            {
                RecordFailure(retryId, current, hasDedupClaim, dedupClaimToken, failure);
                throw;
            }

            DateTime completedUtc = DateTime.UtcNow;
            if (hasDedupClaim)
            {
                AISIWebhookDeliveryStore.CompleteManualReplaySucceeded(
                    current.WebHookID!.Value,
                    current.KeyHash!,
                    dedupClaimToken,
                    retryId,
                    completedUtc,
                    dedupWindow);
            }
            else
            {
                AISIWebhookRetryStore.MarkSucceeded(retryId, completedUtc);
            }
        }
        #endregion

        #region Internals
        private static bool IsActionableStatus(string? status) =>
            string.Equals(status, AISIWebhookRetry.StatusPending, StringComparison.Ordinal) ||
            string.Equals(status, AISIWebhookRetry.StatusSuspectedDuplicate, StringComparison.Ordinal) ||
            string.Equals(status, AISIWebhookRetry.StatusDuplicate, StringComparison.Ordinal) ||
            string.Equals(status, AISIWebhookRetry.StatusProcessing, StringComparison.Ordinal);

        private static void RecordFailure(
            int retryId,
            AISIWebhookRetry current,
            bool hasDedupClaim,
            Guid dedupClaimToken,
            Exception failure)
        {
            try
            {
                DateTime failedUtc = DateTime.UtcNow;
                if (hasDedupClaim)
                {
                    AISIWebhookDeliveryStore.CompleteManualReplayFailed(
                        current.WebHookID!.Value,
                        current.KeyHash!,
                        dedupClaimToken,
                        retryId,
                        failedUtc,
                        failure.Message);
                }
                else
                {
                    AISIWebhookRetryStore.MarkFailed(retryId, failedUtc, failure.Message);
                }
            }
            catch (Exception persistFailure)
            {
                PXTrace.WriteError("Retry {0}: processing failed and the row could not be updated. {1}", retryId, persistFailure);
            }
        }

        private static AuthenticatedWebhookHandlerBase CreateHandler(string? handlerTypeName)
        {
            Type? type = string.IsNullOrEmpty(handlerTypeName) ? null : ResolveLoadedType(handlerTypeName!);
            if (type is null)
            {
                throw new PXException(Messages.RetryHandlerMissing, handlerTypeName);
            }

            if (type.IsAbstract || !typeof(AuthenticatedWebhookHandlerBase).IsAssignableFrom(type))
            {
                throw new PXException(Messages.RetryHandlerInvalid, handlerTypeName);
            }

            try
            {
                return (AuthenticatedWebhookHandlerBase)Activator.CreateInstance(type);
            }
            catch (MemberAccessException failure)
            {
                throw new PXException(failure, Messages.RetryHandlerInvalid, handlerTypeName);
            }
        }

        private static Type? ResolveLoadedType(string fullName)
        {
            foreach (Assembly assembly in AppDomain.CurrentDomain.GetAssemblies())
            {
                Type? type;
                try
                {
                    type = assembly.GetType(fullName, throwOnError: false, ignoreCase: false);
                }
                catch (Exception failure) when (failure is FileNotFoundException || failure is FileLoadException || failure is NotSupportedException)
                {
                    // One assembly with unresolvable dependencies must not hide a handler that lives in another.
                    continue;
                }

                if (type is object)
                {
                    return type;
                }
            }

            return null;
        }
        #endregion
    }
}
