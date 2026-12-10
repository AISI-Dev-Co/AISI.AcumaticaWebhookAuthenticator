// Copyright (c) 2026 AISI Dev Co. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using AISI.AcumaticaWebhookAuthenticator.Acumatica.DAC;
using AISI.AcumaticaWebhookAuthenticator.Deduplication;
using PX.Data;
using PX.Data.BQL;
using PX.Data.BQL.Fluent;

namespace AISI.AcumaticaWebhookAuthenticator.Acumatica
{
    /// <summary>Screenless graph that persists <see cref="AISIWebhookRetry"/> and <see cref="AISIWebhookDedup"/> rows.</summary>
    public class AISIWebhookRetryStore : PXGraph<AISIWebhookRetryStore>
    {
        #region Selects
        // Persist only writes caches bound to a view, so both tables need views here even with no screen.
        public SelectFrom<AISIWebhookRetry>.View Retries = null!;

        public SelectFrom<AISIWebhookDedup>.View DedupEntries = null!;
        #endregion

        #region Methods
        internal int SaveProcessing(
            Guid webhookId,
            string handlerTypeName,
            DateTimeOffset receivedOn,
            string? traceIdentifier,
            string? method,
            string? contentType,
            byte[] body,
            DeduplicationKey key)
        {
            return InsertRetryRow(new AISIWebhookRetry
            {
                WebHookID = webhookId,
                HandlerType = Truncate(handlerTypeName, AISIWebhookRetry.HandlerTypeLength),
                ReceivedOn = receivedOn.UtcDateTime,
                Status = AISIWebhookRetry.StatusProcessing,
                KeyHash = key.KeyHash,
                KeySource = AISIWebhookRetry.ToKeySourceCode(key.Source),
                DeduplicationKey = Truncate(key.DisplayKey, DeduplicationOptions.MaxKeyDisplayLength),
                TraceIdentifier = Truncate(traceIdentifier, AISIWebhookRetry.TraceIdentifierLength),
                Method = Truncate(method, AISIWebhookRetry.MethodLength),
                ContentType = Truncate(contentType, AISIWebhookRetry.ContentTypeLength),
                Body = body,
            });
        }

        internal int SaveFailure(
            Guid webhookId,
            string handlerTypeName,
            DateTimeOffset receivedOn,
            string? traceIdentifier,
            string? method,
            string? contentType,
            byte[] body,
            string failureMessage)
        {
            return InsertRetryRow(new AISIWebhookRetry
            {
                WebHookID = webhookId,
                HandlerType = Truncate(handlerTypeName, AISIWebhookRetry.HandlerTypeLength),
                ReceivedOn = receivedOn.UtcDateTime,
                Status = AISIWebhookRetry.StatusPending,
                AttemptCount = 1,
                LastAttemptOn = receivedOn.UtcDateTime,
                TraceIdentifier = Truncate(traceIdentifier, AISIWebhookRetry.TraceIdentifierLength),
                Method = Truncate(method, AISIWebhookRetry.MethodLength),
                ContentType = Truncate(contentType, AISIWebhookRetry.ContentTypeLength),
                Body = body,
                FailureMessage = Truncate(failureMessage, AISIWebhookRetry.FailureMessageLength),
            });
        }

        internal AISIWebhookRetry? FindCurrent(int retryId) => AISIWebhookRetry.PK.Find(this, retryId);

        internal AISIWebhookDedup? FindDedup(Guid webhookId, string keyHash) =>
            AISIWebhookDedup.PK.Find(this, webhookId, keyHash);

        internal static void Discard(IEnumerable<int> retryIds)
        {
            TimeSpan lease = TimeSpan.FromMinutes(DeduplicationOptions.DefaultProcessingLeaseMinutes);
            DateTime nowUtc = DateTime.UtcNow;

            foreach (int retryId in retryIds)
            {
                try
                {
                    DiscardOne(retryId, nowUtc, lease);
                }
                catch (PXLockViolationException)
                {
                    // Another request or administrator updated this row concurrently; leave it alone.
                }
            }
        }

        internal static bool TryTransitionStatus(int retryId, string expectedStatus, string targetStatus)
        {
            AISIWebhookRetryStore graph = PXGraph.CreateInstance<AISIWebhookRetryStore>();
            AISIWebhookRetry? row = graph.FindCurrent(retryId);
            if (row is null || !string.Equals(row.Status, expectedStatus, StringComparison.Ordinal))
            {
                return false;
            }

            row.Status = targetStatus;
            graph.Retries.Update(row);

            try
            {
                graph.Persist();
                return true;
            }
            catch (PXLockViolationException)
            {
                return false;
            }
        }

        internal static bool TryClaimStaleProcessingWithoutDedup(int retryId, TimeSpan lease)
        {
            AISIWebhookRetryStore graph = PXGraph.CreateInstance<AISIWebhookRetryStore>();
            AISIWebhookRetry? row = graph.FindCurrent(retryId);
            if (row is null ||
                !string.Equals(row.Status, AISIWebhookRetry.StatusProcessing, StringComparison.Ordinal) ||
                !IsProcessingLeaseExpired(row, DateTime.UtcNow, lease))
            {
                return false;
            }

            row.LastAttemptOn = DateTime.UtcNow;
            graph.Retries.Update(row);

            try
            {
                graph.Persist();
                return true;
            }
            catch (PXLockViolationException)
            {
                return false;
            }
        }

        internal static void MarkSucceeded(int retryId, DateTime completedUtc)
        {
            AISIWebhookRetryStore graph = PXGraph.CreateInstance<AISIWebhookRetryStore>();
            AISIWebhookRetry? row = graph.FindCurrent(retryId);
            if (row is null)
            {
                return;
            }

            ApplySucceeded(row, completedUtc);
            graph.Retries.Update(row);
            graph.Persist();
        }

        internal static void MarkFailed(
            int retryId,
            DateTime failedUtc,
            string? failureMessage,
            string? traceIdentifier = null,
            byte[]? body = null)
        {
            AISIWebhookRetryStore graph = PXGraph.CreateInstance<AISIWebhookRetryStore>();
            AISIWebhookRetry? row = graph.FindCurrent(retryId);
            if (row is null)
            {
                return;
            }

            ApplyFailed(row, failedUtc, failureMessage, traceIdentifier, body);
            graph.Retries.Update(row);
            graph.Persist();
        }

        internal static void RevertStatus(int retryId, string targetStatus)
        {
            TryTransitionStatus(retryId, AISIWebhookRetry.StatusProcessing, targetStatus);
        }

        internal static bool IsProcessingLeaseExpired(AISIWebhookRetry row, DateTime nowUtc, TimeSpan lease)
        {
            DateTime startedUtc = DateTime.SpecifyKind(
                row.LastModifiedDateTime ?? row.LastAttemptOn ?? row.ReceivedOn ?? DateTime.MinValue,
                DateTimeKind.Utc);
            return nowUtc - startedUtc >= lease;
        }

        internal static void ApplySucceeded(AISIWebhookRetry row, DateTime completedUtc)
        {
            row.Status = AISIWebhookRetry.StatusSucceeded;
            row.FailureMessage = null;
            // Clear the payload once processing succeeds so completed traffic does not bloat SQL Server or hoard PII.
            row.Body = null;
            row.AttemptCount = (row.AttemptCount ?? 0) + 1;
            row.LastAttemptOn = completedUtc;
        }

        internal static void ApplyFailed(
            AISIWebhookRetry row,
            DateTime failedUtc,
            string? failureMessage,
            string? traceIdentifier = null,
            byte[]? body = null)
        {
            row.Status = AISIWebhookRetry.StatusPending;
            row.FailureMessage = Truncate(failureMessage, AISIWebhookRetry.FailureMessageLength);
            row.AttemptCount = (row.AttemptCount ?? 0) + 1;
            row.LastAttemptOn = failedUtc;

            if (traceIdentifier is object)
            {
                row.TraceIdentifier = Truncate(traceIdentifier, AISIWebhookRetry.TraceIdentifierLength);
            }

            if (body is object)
            {
                row.Body = body;
            }
        }

        internal static string? Truncate(string? value, int maxLength) =>
            value is null || value.Length <= maxLength ? value : value.Substring(0, maxLength);
        #endregion

        #region Internals
        private static void DiscardOne(int retryId, DateTime nowUtc, TimeSpan defaultLease)
        {
            AISIWebhookRetryStore graph = PXGraph.CreateInstance<AISIWebhookRetryStore>();
            AISIWebhookRetry? row = graph.FindCurrent(retryId);
            if (row is null)
            {
                return;
            }

            string? status = row.Status;
            bool isPending = string.Equals(status, AISIWebhookRetry.StatusPending, StringComparison.Ordinal);
            bool isSuspected = string.Equals(status, AISIWebhookRetry.StatusSuspectedDuplicate, StringComparison.Ordinal);
            bool isDuplicate = string.Equals(status, AISIWebhookRetry.StatusDuplicate, StringComparison.Ordinal);
            bool isProcessing = string.Equals(status, AISIWebhookRetry.StatusProcessing, StringComparison.Ordinal);

            if (!isPending && !isSuspected && !isDuplicate && !isProcessing)
            {
                return;
            }

            bool ownsDedupEntry =
                row.OriginalRetryID is null &&
                row.WebHookID.HasValue &&
                !string.IsNullOrEmpty(row.KeyHash);

            if (isProcessing)
            {
                if (ownsDedupEntry)
                {
                    DeduplicationOptions policy = ErpDeduplicationPolicyProvider.GetPolicy(row.WebHookID!.Value);
                    AISIWebhookDedup? dedup = graph.FindDedup(row.WebHookID.Value, row.KeyHash!);
                    if (dedup is object)
                    {
                        DateTime claimedOnUtc = DateTime.SpecifyKind(dedup.ClaimedOn ?? DateTime.MinValue, DateTimeKind.Utc);
                        if (!string.Equals(dedup.Status, AISIWebhookRetry.StatusProcessing, StringComparison.Ordinal) ||
                            (dedup.RetryID.HasValue && dedup.RetryID.Value != retryId) ||
                            nowUtc - claimedOnUtc < policy.ProcessingLease)
                        {
                            return;
                        }

                        TimeSpan window = AISIWebhookRetry.IsExplicitKeySourceCode(row.KeySource)
                            ? policy.IdWindow
                            : policy.BodyHashWindow;
                        dedup.Status = AISIWebhookRetry.StatusDiscarded;
                        dedup.ExpiresOn = nowUtc.Add(window);
                        dedup.LastSeenOn = nowUtc;
                        graph.DedupEntries.Update(dedup);
                    }
                }
                else if (!IsProcessingLeaseExpired(row, nowUtc, defaultLease))
                {
                    return;
                }
            }
            else if (isPending && ownsDedupEntry)
            {
                // Only a Needs Processing row that owns the canonical dedup entry updates AISIWebhookDedup; duplicates leave the original intact.
                AISIWebhookDedup? dedup = graph.FindDedup(row.WebHookID!.Value, row.KeyHash!);
                if (dedup is object &&
                    string.Equals(dedup.Status, AISIWebhookRetry.StatusPending, StringComparison.Ordinal) &&
                    (!dedup.RetryID.HasValue || dedup.RetryID.Value == retryId))
                {
                    DeduplicationOptions policy = ErpDeduplicationPolicyProvider.GetPolicy(row.WebHookID.Value);
                    TimeSpan window = AISIWebhookRetry.IsExplicitKeySourceCode(row.KeySource)
                        ? policy.IdWindow
                        : policy.BodyHashWindow;
                    dedup.Status = AISIWebhookRetry.StatusDiscarded;
                    dedup.ExpiresOn = nowUtc.Add(window);
                    dedup.LastSeenOn = nowUtc;
                    graph.DedupEntries.Update(dedup);
                }
            }

            row.Status = AISIWebhookRetry.StatusDiscarded;
            graph.Retries.Update(row);
            graph.Persist();
        }

        private int InsertRetryRow(AISIWebhookRetry row)
        {
            // The row must stay Inserted, because an Update before Persist becomes an UPDATE on an identity that does not exist yet.
            AISIWebhookRetry? inserted = Retries.Insert(row);
            if (inserted is null)
            {
                throw new PXException(Messages.RetryNotSaved);
            }

            Persist();
            return inserted.RetryID!.Value;
        }
        #endregion
    }
}
