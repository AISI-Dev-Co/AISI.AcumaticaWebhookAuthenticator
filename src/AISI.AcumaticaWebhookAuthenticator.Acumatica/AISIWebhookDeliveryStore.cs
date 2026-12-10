// Copyright (c) 2026 AISI Dev Co. Licensed under the MIT License.

using System;
using System.Collections.Concurrent;
using AISI.AcumaticaWebhookAuthenticator.Acumatica.DAC;
using AISI.AcumaticaWebhookAuthenticator.Deduplication;
using PX.Data;
using PX.Data.BQL;
using PX.Data.BQL.Fluent;

namespace AISI.AcumaticaWebhookAuthenticator.Acumatica
{
    /// <summary>Graph-persisted deduplication and delivery store using optimistic concurrency on <see cref="AISIWebhookDedup"/> and <see cref="AISIWebhookRetry"/>.</summary>
    internal sealed class AISIWebhookDeliveryStore : IWebhookDeliveryStore
    {
        #region Constants and state
        private const int MaxClaimAttempts = 5;
        private const int MaxCompletionRetries = 2;
        private const int PruneBatchSize = 200;
        private static readonly TimeSpan PruneInterval = TimeSpan.FromMinutes(15);

        private static readonly ConcurrentDictionary<string, DateTime> LastPrunedUtc =
            new ConcurrentDictionary<string, DateTime>(StringComparer.Ordinal);
        #endregion

        #region IWebhookDeliveryStore
        public DeliveryClaimResult TryClaim(DeliveryClaimRequest request)
        {
            if (request is null)
            {
                throw new ArgumentNullException(nameof(request));
            }

            DateTime nowUtc = request.ReceivedOn.UtcDateTime;
            DateTime expiresUtc = nowUtc.Add(request.Key.Window);
            string keySourceCode = AISIWebhookRetry.ToKeySourceCode(request.Key.Source);

            for (int attempt = 0; attempt < MaxClaimAttempts; attempt++)
            {
                Guid claimToken = Guid.NewGuid();

                try
                {
                    if (TryInsertDedupRow(request.WebhookId, request.Key, keySourceCode, claimToken, nowUtc, expiresUtc))
                    {
                        return AttachDeliveryRowForFreshClaim(request, claimToken);
                    }
                }
                catch (Exception failure) when (IsTransientConflict(failure))
                {
                    continue;
                }

                AISIWebhookRetryStore graph = PXGraph.CreateInstance<AISIWebhookRetryStore>();
                AISIWebhookDedup? existing = graph.FindDedup(request.WebhookId, request.Key.KeyHash);
                if (existing is null)
                {
                    continue;
                }

                string status = (existing.Status ?? string.Empty).Trim();
                DateTime claimedOnUtc = DateTime.SpecifyKind(existing.ClaimedOn ?? DateTime.MinValue, DateTimeKind.Utc);
                DateTime expiresOnUtc = DateTime.SpecifyKind(existing.ExpiresOn ?? DateTime.MinValue, DateTimeKind.Utc);

                if (string.Equals(status, AISIWebhookRetry.StatusProcessing, StringComparison.Ordinal))
                {
                    if (nowUtc - claimedOnUtc < request.ProcessingLease)
                    {
                        return DeliveryClaimResult.InProgress();
                    }

                    int? priorRetryId = existing.RetryID;
                    if (!TryPersistExpiredLeaseTakeover(graph, existing, request.Key, keySourceCode, claimToken, nowUtc, expiresUtc))
                    {
                        continue;
                    }

                    return AttachDeliveryRowForReclaimedLease(request, priorRetryId, claimToken);
                }

                if (string.Equals(status, AISIWebhookRetry.StatusPending, StringComparison.Ordinal))
                {
                    int? priorRetryId = existing.RetryID;
                    if (!TryPersistPendingReclaim(graph, existing, claimToken, nowUtc, expiresUtc))
                    {
                        continue;
                    }

                    return AttachDeliveryRowForPendingReclaim(request, priorRetryId, claimToken);
                }

                bool isTerminal =
                    string.Equals(status, AISIWebhookRetry.StatusSucceeded, StringComparison.Ordinal) ||
                    string.Equals(status, AISIWebhookRetry.StatusDiscarded, StringComparison.Ordinal);

                if (isTerminal && expiresOnUtc > nowUtc)
                {
                    DeliveryStatus existingStatus = string.Equals(status, AISIWebhookRetry.StatusDiscarded, StringComparison.Ordinal)
                        ? DeliveryStatus.Discarded
                        : DeliveryStatus.Succeeded;

                    return DeliveryClaimResult.AlreadyCompleted(existing.RetryID, existingStatus);
                }

                // Expired terminal entries are recycled in place so the key can be accepted again outside the window.
                if (TryPersistExpiredRecycle(graph, existing, request.Key, keySourceCode, claimToken, nowUtc, expiresUtc))
                {
                    return AttachDeliveryRowForFreshClaim(request, claimToken);
                }
            }

            return DeliveryClaimResult.InProgress();
        }

        public void CompleteSuccess(DeliveryCompletion completion)
        {
            DateTime completedUtc = completion.CompletedOn.UtcDateTime;
            DateTime expiresUtc = completedUtc.Add(completion.Window);

            RetryOnConflict(() =>
            {
                AISIWebhookRetryStore graph = PXGraph.CreateInstance<AISIWebhookRetryStore>();
                AISIWebhookDedup? dedup = graph.FindDedup(completion.WebhookId, completion.KeyHash);
                if (dedup is null || dedup.ClaimToken != completion.ClaimToken)
                {
                    return;
                }

                dedup.Status = AISIWebhookRetry.StatusSucceeded;
                dedup.ExpiresOn = expiresUtc;
                dedup.LastSeenOn = completedUtc;
                graph.DedupEntries.Update(dedup);

                if (completion.DeliveryId.HasValue)
                {
                    AISIWebhookRetry? retry = graph.FindCurrent(completion.DeliveryId.Value);
                    if (retry is object)
                    {
                        AISIWebhookRetryStore.ApplySucceeded(retry, completedUtc);
                        graph.Retries.Update(retry);
                    }
                }

                graph.Persist();
            });

            TryPruneExpiredEntries(completedUtc);
        }

        public void CompleteFailure(DeliveryFailure failure)
        {
            DateTime failedUtc = failure.FailedOn.UtcDateTime;

            RetryOnConflict(() =>
            {
                AISIWebhookRetryStore graph = PXGraph.CreateInstance<AISIWebhookRetryStore>();
                AISIWebhookDedup? dedup = graph.FindDedup(failure.WebhookId, failure.KeyHash);
                if (dedup is null || dedup.ClaimToken != failure.ClaimToken)
                {
                    return;
                }

                dedup.Status = AISIWebhookRetry.StatusPending;
                dedup.LastSeenOn = failedUtc;
                graph.DedupEntries.Update(dedup);

                if (failure.DeliveryId.HasValue)
                {
                    AISIWebhookRetry? retry = graph.FindCurrent(failure.DeliveryId.Value);
                    if (retry is object)
                    {
                        AISIWebhookRetryStore.ApplyFailed(
                            retry,
                            failedUtc,
                            failure.FailureMessage,
                            failure.TraceIdentifier,
                            failure.Body);
                        graph.Retries.Update(retry);
                    }
                }

                graph.Persist();
            });
        }

        public void ReleaseClaim(DeliveryRelease release)
        {
            RetryOnConflict(() =>
            {
                AISIWebhookRetryStore graph = PXGraph.CreateInstance<AISIWebhookRetryStore>();
                AISIWebhookDedup? dedup = graph.FindDedup(release.WebhookId, release.KeyHash);
                if (dedup is null || dedup.ClaimToken != release.ClaimToken)
                {
                    return;
                }

                if (release.ReclaimedPending)
                {
                    dedup.Status = AISIWebhookRetry.StatusPending;
                    graph.DedupEntries.Update(dedup);

                    if (release.DeliveryId.HasValue)
                    {
                        AISIWebhookRetry? retry = graph.FindCurrent(release.DeliveryId.Value);
                        if (retry is object && string.Equals(retry.Status, AISIWebhookRetry.StatusProcessing, StringComparison.Ordinal))
                        {
                            retry.Status = AISIWebhookRetry.StatusPending;
                            graph.Retries.Update(retry);
                        }
                    }

                    graph.Persist();
                    return;
                }

                graph.DedupEntries.Delete(dedup);

                if (release.DeliveryId.HasValue)
                {
                    AISIWebhookRetry? retry = graph.FindCurrent(release.DeliveryId.Value);
                    if (retry is object && string.Equals(retry.Status, AISIWebhookRetry.StatusProcessing, StringComparison.Ordinal))
                    {
                        graph.Retries.Delete(retry);
                    }
                }

                graph.Persist();
            });
        }

        public void RecordDuplicate(DuplicateDeliveryRecord record)
        {
            DateTime receivedUtc = record.ReceivedOn.UtcDateTime;
            string status = record.DuplicateStatus == DeliveryStatus.SuspectedDuplicate
                ? AISIWebhookRetry.StatusSuspectedDuplicate
                : AISIWebhookRetry.StatusDuplicate;

            RetryOnConflict(() =>
            {
                AISIWebhookRetryStore graph = PXGraph.CreateInstance<AISIWebhookRetryStore>();
                AISIWebhookDedup? dedup = graph.FindDedup(record.WebhookId, record.Key.KeyHash);
                if (dedup is object)
                {
                    dedup.DuplicateCount = (dedup.DuplicateCount ?? 0) + 1;
                    dedup.LastSeenOn = receivedUtc;
                    graph.DedupEntries.Update(dedup);
                }

                graph.Retries.Insert(new AISIWebhookRetry
                {
                    WebHookID = record.WebhookId,
                    HandlerType = AISIWebhookRetryStore.Truncate(record.HandlerTypeName, AISIWebhookRetry.HandlerTypeLength),
                    ReceivedOn = receivedUtc,
                    Status = status,
                    KeyHash = record.Key.KeyHash,
                    KeySource = AISIWebhookRetry.ToKeySourceCode(record.Key.Source),
                    DeduplicationKey = AISIWebhookRetryStore.Truncate(record.Key.DisplayKey, DeduplicationOptions.MaxKeyDisplayLength),
                    OriginalRetryID = record.OriginalDeliveryId,
                    TraceIdentifier = AISIWebhookRetryStore.Truncate(record.TraceIdentifier, AISIWebhookRetry.TraceIdentifierLength),
                    Method = AISIWebhookRetryStore.Truncate(record.Method, AISIWebhookRetry.MethodLength),
                    ContentType = AISIWebhookRetryStore.Truncate(record.ContentType, AISIWebhookRetry.ContentTypeLength),
                    Body = record.Body,
                });

                graph.Persist();
            });
        }

        public void SaveUnkeyedFailure(UnkeyedFailureRecord record)
        {
            PXGraph.CreateInstance<AISIWebhookRetryStore>().SaveFailure(
                record.WebhookId,
                record.HandlerTypeName,
                record.ReceivedOn,
                record.TraceIdentifier,
                record.Method,
                record.ContentType,
                record.Body,
                record.FailureMessage);
        }
        #endregion

        #region Manual replay and maintenance helpers
        internal static ManualReplayClaim TryClaimDedupForManualReplay(
            Guid webhookId,
            string keyHash,
            string? keySourceCode,
            string? displayKey,
            int retryId,
            DeduplicationOptions policy)
        {
            DateTime nowUtc = DateTime.UtcNow;
            TimeSpan window = AISIWebhookRetry.IsExplicitKeySourceCode(keySourceCode)
                ? policy.IdWindow
                : policy.BodyHashWindow;

            DateTime expiresUtc = nowUtc.Add(window > TimeSpan.Zero ? window : TimeSpan.FromMinutes(DeduplicationOptions.DefaultBodyHashWindowMinutes));
            string source = string.IsNullOrEmpty(keySourceCode) ? AISIWebhookRetry.KeySourceBodyHash : keySourceCode!;

            for (int attempt = 0; attempt < MaxClaimAttempts; attempt++)
            {
                Guid claimToken = Guid.NewGuid();
                AISIWebhookRetryStore graph = PXGraph.CreateInstance<AISIWebhookRetryStore>();
                AISIWebhookDedup? existing = graph.FindDedup(webhookId, keyHash);

                if (existing is null)
                {
                    try
                    {
                        graph.DedupEntries.Insert(new AISIWebhookDedup
                        {
                            WebHookID = webhookId,
                            KeyHash = keyHash,
                            KeySource = source,
                            DeduplicationKey = displayKey,
                            Status = AISIWebhookRetry.StatusProcessing,
                            ClaimToken = claimToken,
                            ClaimedOn = nowUtc,
                            ExpiresOn = expiresUtc,
                            LastSeenOn = nowUtc,
                            DuplicateCount = 0,
                            RetryID = retryId,
                        });
                        graph.Persist();
                        return ManualReplayClaim.Acquired(claimToken, window);
                    }
                    catch (Exception failure) when (IsTransientConflict(failure))
                    {
                        continue;
                    }
                }

                string status = (existing.Status ?? string.Empty).Trim();
                DateTime claimedOnUtc = DateTime.SpecifyKind(existing.ClaimedOn ?? DateTime.MinValue, DateTimeKind.Utc);

                if (string.Equals(status, AISIWebhookRetry.StatusProcessing, StringComparison.Ordinal))
                {
                    if (existing.RetryID.HasValue && existing.RetryID.Value != retryId)
                    {
                        return ManualReplayClaim.NotPending();
                    }

                    if (nowUtc - claimedOnUtc < policy.ProcessingLease)
                    {
                        return ManualReplayClaim.InProgress();
                    }

                    if (TryPersistManualReplayTakeover(graph, existing, claimToken, retryId, nowUtc, expiresUtc))
                    {
                        return ManualReplayClaim.Acquired(claimToken, window);
                    }

                    continue;
                }

                if (string.Equals(status, AISIWebhookRetry.StatusPending, StringComparison.Ordinal))
                {
                    if (existing.RetryID.HasValue && existing.RetryID.Value != retryId)
                    {
                        return ManualReplayClaim.NotPending();
                    }

                    if (TryPersistManualReplayTakeover(graph, existing, claimToken, retryId, nowUtc, expiresUtc))
                    {
                        return ManualReplayClaim.Acquired(claimToken, window);
                    }

                    continue;
                }

                return ManualReplayClaim.NotPending();
            }

            return ManualReplayClaim.InProgress();
        }

        internal static void CompleteManualReplaySucceeded(
            Guid webhookId,
            string keyHash,
            Guid claimToken,
            int retryId,
            DateTime completedUtc,
            TimeSpan window)
        {
            DateTime expiresUtc = completedUtc.Add(window);

            RetryOnConflict(() =>
            {
                AISIWebhookRetryStore graph = PXGraph.CreateInstance<AISIWebhookRetryStore>();
                AISIWebhookDedup? dedup = graph.FindDedup(webhookId, keyHash);
                if (dedup is object && dedup.ClaimToken == claimToken)
                {
                    dedup.Status = AISIWebhookRetry.StatusSucceeded;
                    dedup.ExpiresOn = expiresUtc;
                    dedup.LastSeenOn = completedUtc;
                    graph.DedupEntries.Update(dedup);
                }

                AISIWebhookRetry? retry = graph.FindCurrent(retryId);
                if (retry is object)
                {
                    AISIWebhookRetryStore.ApplySucceeded(retry, completedUtc);
                    graph.Retries.Update(retry);
                }

                graph.Persist();
            });
        }

        internal static void CompleteManualReplayFailed(
            Guid webhookId,
            string keyHash,
            Guid claimToken,
            int retryId,
            DateTime failedUtc,
            string failureMessage)
        {
            RetryOnConflict(() =>
            {
                AISIWebhookRetryStore graph = PXGraph.CreateInstance<AISIWebhookRetryStore>();
                AISIWebhookDedup? dedup = graph.FindDedup(webhookId, keyHash);
                if (dedup is object && dedup.ClaimToken == claimToken)
                {
                    dedup.Status = AISIWebhookRetry.StatusPending;
                    dedup.LastSeenOn = failedUtc;
                    graph.DedupEntries.Update(dedup);
                }

                AISIWebhookRetry? retry = graph.FindCurrent(retryId);
                if (retry is object)
                {
                    AISIWebhookRetryStore.ApplyFailed(retry, failedUtc, failureMessage);
                    graph.Retries.Update(retry);
                }

                graph.Persist();
            });
        }

        internal static void RevertManualReplayToPending(Guid webhookId, string keyHash, Guid claimToken)
        {
            RetryOnConflict(() =>
            {
                AISIWebhookRetryStore graph = PXGraph.CreateInstance<AISIWebhookRetryStore>();
                AISIWebhookDedup? dedup = graph.FindDedup(webhookId, keyHash);
                if (dedup is null || dedup.ClaimToken != claimToken)
                {
                    return;
                }

                dedup.Status = AISIWebhookRetry.StatusPending;
                graph.DedupEntries.Update(dedup);
                graph.Persist();
            });
        }

        internal static void DeleteEntriesForWebhook(Guid webhookId)
        {
            AISIWebhookRetryStore graph = PXGraph.CreateInstance<AISIWebhookRetryStore>();
            bool anyDeleted = false;

            foreach (AISIWebhookDedup entry in SelectFrom<AISIWebhookDedup>
                .Where<AISIWebhookDedup.webHookID.IsEqual<@P.AsGuid>>
                .View.Select(graph, webhookId))
            {
                graph.DedupEntries.Delete(entry);
                anyDeleted = true;
            }

            if (anyDeleted)
            {
                graph.Persist();
            }
        }
        #endregion

        #region Internals
        private static bool TryInsertDedupRow(
            Guid webhookId,
            DeduplicationKey key,
            string keySourceCode,
            Guid claimToken,
            DateTime nowUtc,
            DateTime expiresUtc)
        {
            AISIWebhookRetryStore graph = PXGraph.CreateInstance<AISIWebhookRetryStore>();
            graph.DedupEntries.Insert(new AISIWebhookDedup
            {
                WebHookID = webhookId,
                KeyHash = key.KeyHash,
                KeySource = keySourceCode,
                DeduplicationKey = key.DisplayKey,
                Status = AISIWebhookRetry.StatusProcessing,
                ClaimToken = claimToken,
                ClaimedOn = nowUtc,
                ExpiresOn = expiresUtc,
                LastSeenOn = nowUtc,
                DuplicateCount = 0,
                RetryID = null,
            });

            try
            {
                graph.Persist();
                return true;
            }
            catch (PXLockViolationException)
            {
                return false;
            }
            catch (PXDatabaseException failure) when (failure.ErrorCode == PXDbExceptions.PrimaryKeyConstraintViolation)
            {
                return false;
            }
        }

        private static bool TryPersistExpiredLeaseTakeover(
            AISIWebhookRetryStore graph,
            AISIWebhookDedup existing,
            DeduplicationKey key,
            string keySourceCode,
            Guid newToken,
            DateTime nowUtc,
            DateTime expiresUtc)
        {
            existing.KeySource = keySourceCode;
            existing.DeduplicationKey = key.DisplayKey;
            existing.ClaimToken = newToken;
            existing.ClaimedOn = nowUtc;
            existing.ExpiresOn = expiresUtc;
            existing.LastSeenOn = nowUtc;
            graph.DedupEntries.Update(existing);

            return TryPersistOptimistic(graph);
        }

        private static bool TryPersistPendingReclaim(
            AISIWebhookRetryStore graph,
            AISIWebhookDedup existing,
            Guid newToken,
            DateTime nowUtc,
            DateTime expiresUtc)
        {
            existing.Status = AISIWebhookRetry.StatusProcessing;
            existing.ClaimToken = newToken;
            existing.ClaimedOn = nowUtc;
            existing.ExpiresOn = expiresUtc;
            existing.LastSeenOn = nowUtc;
            graph.DedupEntries.Update(existing);

            return TryPersistOptimistic(graph);
        }

        private static bool TryPersistExpiredRecycle(
            AISIWebhookRetryStore graph,
            AISIWebhookDedup existing,
            DeduplicationKey key,
            string keySourceCode,
            Guid newToken,
            DateTime nowUtc,
            DateTime expiresUtc)
        {
            existing.KeySource = keySourceCode;
            existing.DeduplicationKey = key.DisplayKey;
            existing.Status = AISIWebhookRetry.StatusProcessing;
            existing.ClaimToken = newToken;
            existing.ClaimedOn = nowUtc;
            existing.ExpiresOn = expiresUtc;
            existing.LastSeenOn = nowUtc;
            existing.DuplicateCount = 0;
            existing.RetryID = null;
            graph.DedupEntries.Update(existing);

            return TryPersistOptimistic(graph);
        }

        private static bool TryPersistManualReplayTakeover(
            AISIWebhookRetryStore graph,
            AISIWebhookDedup existing,
            Guid newToken,
            int retryId,
            DateTime nowUtc,
            DateTime expiresUtc)
        {
            existing.Status = AISIWebhookRetry.StatusProcessing;
            existing.ClaimToken = newToken;
            existing.ClaimedOn = nowUtc;
            existing.ExpiresOn = expiresUtc;
            existing.LastSeenOn = nowUtc;
            existing.RetryID = retryId;
            graph.DedupEntries.Update(existing);

            return TryPersistOptimistic(graph);
        }

        private static bool TryPersistOptimistic(AISIWebhookRetryStore graph)
        {
            try
            {
                graph.Persist();
                return true;
            }
            catch (Exception failure) when (IsTransientConflict(failure))
            {
                return false;
            }
        }

        private static DeliveryClaimResult AttachDeliveryRowForFreshClaim(DeliveryClaimRequest request, Guid claimToken)
        {
            try
            {
                int retryId = PXGraph.CreateInstance<AISIWebhookRetryStore>().SaveProcessing(
                    request.WebhookId,
                    request.HandlerTypeName,
                    request.ReceivedOn,
                    request.TraceIdentifier,
                    request.Method,
                    request.ContentType,
                    request.Body,
                    request.Key);

                SetDedupRetryId(request.WebhookId, request.Key.KeyHash, claimToken, retryId);
                return DeliveryClaimResult.Claimed(claimToken, retryId, reclaimedPending: false);
            }
            catch
            {
                DeleteDedupByClaim(request.WebhookId, request.Key.KeyHash, claimToken);
                throw;
            }
        }

        private static DeliveryClaimResult AttachDeliveryRowForReclaimedLease(
            DeliveryClaimRequest request,
            int? existingRetryId,
            Guid claimToken)
        {
            // Keep existing delivery rows as Needs Processing on cancellation so prior failure history is never deleted.
            if (existingRetryId.HasValue)
            {
                try
                {
                    if (MarkRetryProcessing(existingRetryId.Value))
                    {
                        return DeliveryClaimResult.Claimed(claimToken, existingRetryId.Value, reclaimedPending: true);
                    }
                }
                catch
                {
                    RevertManualReplayToPending(request.WebhookId, request.Key.KeyHash, claimToken);
                    throw;
                }
            }

            return AttachDeliveryRowForFreshClaim(request, claimToken);
        }

        private static DeliveryClaimResult AttachDeliveryRowForPendingReclaim(
            DeliveryClaimRequest request,
            int? existingRetryId,
            Guid claimToken)
        {
            try
            {
                if (existingRetryId.HasValue && MarkRetryProcessing(existingRetryId.Value))
                {
                    return DeliveryClaimResult.Claimed(claimToken, existingRetryId.Value, reclaimedPending: true);
                }

                int retryId = PXGraph.CreateInstance<AISIWebhookRetryStore>().SaveProcessing(
                    request.WebhookId,
                    request.HandlerTypeName,
                    request.ReceivedOn,
                    request.TraceIdentifier,
                    request.Method,
                    request.ContentType,
                    request.Body,
                    request.Key);

                SetDedupRetryId(request.WebhookId, request.Key.KeyHash, claimToken, retryId);
                return DeliveryClaimResult.Claimed(claimToken, retryId, reclaimedPending: true);
            }
            catch
            {
                RevertManualReplayToPending(request.WebhookId, request.Key.KeyHash, claimToken);
                throw;
            }
        }

        private static bool MarkRetryProcessing(int retryId)
        {
            AISIWebhookRetryStore graph = PXGraph.CreateInstance<AISIWebhookRetryStore>();
            AISIWebhookRetry? retry = graph.FindCurrent(retryId);
            if (retry is null)
            {
                return false;
            }

            retry.Status = AISIWebhookRetry.StatusProcessing;
            graph.Retries.Update(retry);
            graph.Persist();
            return true;
        }

        private static void SetDedupRetryId(Guid webhookId, string keyHash, Guid claimToken, int retryId)
        {
            RetryOnConflict(() =>
            {
                AISIWebhookRetryStore graph = PXGraph.CreateInstance<AISIWebhookRetryStore>();
                AISIWebhookDedup? dedup = graph.FindDedup(webhookId, keyHash);
                if (dedup is null || dedup.ClaimToken != claimToken)
                {
                    return;
                }

                dedup.RetryID = retryId;
                graph.DedupEntries.Update(dedup);
                graph.Persist();
            });
        }

        private static void DeleteDedupByClaim(Guid webhookId, string keyHash, Guid claimToken)
        {
            try
            {
                AISIWebhookRetryStore graph = PXGraph.CreateInstance<AISIWebhookRetryStore>();
                AISIWebhookDedup? dedup = graph.FindDedup(webhookId, keyHash);
                if (dedup is null || dedup.ClaimToken != claimToken)
                {
                    return;
                }

                graph.DedupEntries.Delete(dedup);
                graph.Persist();
            }
            catch (Exception failure) when (IsTransientConflict(failure))
            {
            }
        }

        private static void TryPruneExpiredEntries(DateTime nowUtc)
        {
            string company = PXAccess.GetCompanyName();
            if (LastPrunedUtc.TryGetValue(company, out DateTime lastPruned) && nowUtc - lastPruned < PruneInterval)
            {
                return;
            }

            bool wonPrune = LastPrunedUtc.TryGetValue(company, out DateTime existing)
                ? LastPrunedUtc.TryUpdate(company, nowUtc, existing)
                : LastPrunedUtc.TryAdd(company, nowUtc);

            if (!wonPrune)
            {
                return;
            }

            try
            {
                DateTime cutoffUtc = nowUtc.AddSeconds(-1);
                AISIWebhookRetryStore graph = PXGraph.CreateInstance<AISIWebhookRetryStore>();
                bool anyDeleted = false;

                // Only expired terminal rows are pruned in bounded batches so pending retries and active claims are untouched.
                foreach (AISIWebhookDedup expired in SelectFrom<AISIWebhookDedup>
                    .Where<AISIWebhookDedup.expiresOn.IsLess<@P.AsDateTime>
                        .And<Brackets<AISIWebhookDedup.status.IsEqual<AISIWebhookRetry.statusSucceeded>
                            .Or<AISIWebhookDedup.status.IsEqual<AISIWebhookRetry.statusDiscarded>>>>>
                    .View.SelectWindowed(graph, 0, PruneBatchSize, cutoffUtc))
                {
                    graph.DedupEntries.Delete(expired);
                    anyDeleted = true;
                }

                if (anyDeleted)
                {
                    graph.Persist();
                }
            }
            catch (Exception failure)
            {
                PXTrace.WriteWarning("Webhook deduplication cleanup skipped: {0}", failure.Message);
            }
        }

        private static void RetryOnConflict(Action operation)
        {
            for (int attempt = 0; attempt <= MaxCompletionRetries; attempt++)
            {
                try
                {
                    operation();
                    return;
                }
                catch (Exception failure) when (IsTransientConflict(failure) && attempt < MaxCompletionRetries)
                {
                }
            }
        }

        private static bool IsTransientConflict(Exception failure) =>
            failure is PXLockViolationException ||
            (failure is PXDatabaseException db &&
             (db.ErrorCode == PXDbExceptions.PrimaryKeyConstraintViolation ||
              db.ErrorCode == PXDbExceptions.Deadlock));

        internal readonly struct ManualReplayClaim
        {
            private ManualReplayClaim(bool acquired, bool inProgress, Guid claimToken, TimeSpan window)
            {
                IsAcquired = acquired;
                IsInProgress = inProgress;
                ClaimToken = claimToken;
                Window = window;
            }

            public bool IsAcquired { get; }

            public bool IsInProgress { get; }

            public Guid ClaimToken { get; }

            public TimeSpan Window { get; }

            public static ManualReplayClaim Acquired(Guid claimToken, TimeSpan window) =>
                new ManualReplayClaim(true, false, claimToken, window);

            public static ManualReplayClaim InProgress() =>
                new ManualReplayClaim(false, true, Guid.Empty, TimeSpan.Zero);

            public static ManualReplayClaim NotPending() =>
                new ManualReplayClaim(false, false, Guid.Empty, TimeSpan.Zero);
        }
        #endregion
    }
}
