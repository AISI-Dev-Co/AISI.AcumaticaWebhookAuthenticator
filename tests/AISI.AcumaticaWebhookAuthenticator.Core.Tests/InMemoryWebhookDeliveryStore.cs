// Copyright (c) 2026 AISI Dev Co. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Linq;
using AISI.AcumaticaWebhookAuthenticator.Deduplication;

namespace AISI.AcumaticaWebhookAuthenticator.Tests
{
    /// <summary>Thread-safe in-memory mirror of <c>AISIWebhookDedup</c> and <c>AISIWebhookRetry</c> CAS semantics.</summary>
    internal sealed class InMemoryWebhookDeliveryStore : IWebhookDeliveryStore
    {
        private readonly object _gate = new();
        private readonly Dictionary<(Guid WebhookId, string KeyHash), DedupRow> _dedup = new();
        private readonly List<DeliveryRow> _deliveries = new();
        private int _nextId;

        internal Exception? ThrowOnTryClaim { get; set; }

        internal Exception? ThrowOnCompleteSuccess { get; set; }

        internal Exception? ThrowOnCompleteFailure { get; set; }

        internal Exception? ThrowOnReleaseClaim { get; set; }

        internal Exception? ThrowOnRecordDuplicate { get; set; }

        internal IReadOnlyList<DeliveryRow> Deliveries
        {
            get
            {
                lock (_gate)
                {
                    return _deliveries.ToList();
                }
            }
        }

        internal DedupRow? GetDedup(Guid webhookId, string keyHash)
        {
            lock (_gate)
            {
                return _dedup.TryGetValue((webhookId, keyHash), out DedupRow? row) ? row : null;
            }
        }

        public DeliveryClaimResult TryClaim(DeliveryClaimRequest request)
        {
            if (ThrowOnTryClaim is object)
            {
                throw ThrowOnTryClaim;
            }

            lock (_gate)
            {
                (Guid, string) pk = (request.WebhookId, request.Key.KeyHash);
                DateTimeOffset now = request.ReceivedOn;
                DateTimeOffset expires = now.Add(request.Key.Window);
                Guid token = Guid.NewGuid();

                if (!_dedup.TryGetValue(pk, out DedupRow? existing))
                {
                    DeliveryRow row = CreateDeliveryRow(request, DeliveryStatus.Processing);
                    _dedup[pk] = new DedupRow
                    {
                        WebhookId = request.WebhookId,
                        KeyHash = request.Key.KeyHash,
                        Source = request.Key.Source,
                        DisplayKey = request.Key.DisplayKey,
                        Status = DeliveryStatus.Processing,
                        ClaimToken = token,
                        ClaimedOn = now,
                        ExpiresOn = expires,
                        LastSeenOn = now,
                        DeliveryId = row.Id,
                    };

                    return DeliveryClaimResult.Claimed(token, row.Id, reclaimedPending: false);
                }

                if (existing.Status == DeliveryStatus.Processing)
                {
                    if (now - existing.ClaimedOn < request.ProcessingLease)
                    {
                        return DeliveryClaimResult.InProgress();
                    }

                    existing.Source = request.Key.Source;
                    existing.DisplayKey = request.Key.DisplayKey;
                    existing.ClaimToken = token;
                    existing.ClaimedOn = now;
                    existing.ExpiresOn = expires;
                    existing.LastSeenOn = now;

                    if (existing.DeliveryId.HasValue)
                    {
                        DeliveryRow existingDelivery = FindDeliveryLocked(existing.DeliveryId.Value);
                        existingDelivery.Status = DeliveryStatus.Processing;
                        return DeliveryClaimResult.Claimed(token, existingDelivery.Id, reclaimedPending: true);
                    }

                    DeliveryRow replacement = CreateDeliveryRow(request, DeliveryStatus.Processing);
                    existing.DeliveryId = replacement.Id;
                    return DeliveryClaimResult.Claimed(token, replacement.Id, reclaimedPending: false);
                }

                if (existing.Status == DeliveryStatus.Pending)
                {
                    existing.Status = DeliveryStatus.Processing;
                    existing.ClaimToken = token;
                    existing.ClaimedOn = now;
                    existing.ExpiresOn = expires;
                    existing.LastSeenOn = now;

                    DeliveryRow pendingDelivery = FindDeliveryLocked(existing.DeliveryId!.Value);
                    pendingDelivery.Status = DeliveryStatus.Processing;
                    return DeliveryClaimResult.Claimed(token, pendingDelivery.Id, reclaimedPending: true);
                }

                bool isTerminal = existing.Status == DeliveryStatus.Succeeded || existing.Status == DeliveryStatus.Discarded;
                if (isTerminal && existing.ExpiresOn > now)
                {
                    return DeliveryClaimResult.AlreadyCompleted(existing.DeliveryId, existing.Status);
                }

                DeliveryRow recycledDelivery = CreateDeliveryRow(request, DeliveryStatus.Processing);
                existing.Source = request.Key.Source;
                existing.DisplayKey = request.Key.DisplayKey;
                existing.Status = DeliveryStatus.Processing;
                existing.ClaimToken = token;
                existing.ClaimedOn = now;
                existing.ExpiresOn = expires;
                existing.LastSeenOn = now;
                existing.DuplicateCount = 0;
                existing.DeliveryId = recycledDelivery.Id;

                return DeliveryClaimResult.Claimed(token, recycledDelivery.Id, reclaimedPending: false);
            }
        }

        public void CompleteSuccess(DeliveryCompletion completion)
        {
            if (ThrowOnCompleteSuccess is object)
            {
                throw ThrowOnCompleteSuccess;
            }

            lock (_gate)
            {
                if (!_dedup.TryGetValue((completion.WebhookId, completion.KeyHash), out DedupRow? entry) ||
                    entry.ClaimToken != completion.ClaimToken)
                {
                    return;
                }

                entry.Status = DeliveryStatus.Succeeded;
                entry.ExpiresOn = completion.CompletedOn.Add(completion.Window);
                entry.LastSeenOn = completion.CompletedOn;

                if (completion.DeliveryId.HasValue)
                {
                    DeliveryRow row = FindDeliveryLocked(completion.DeliveryId.Value);
                    row.Status = DeliveryStatus.Succeeded;
                    row.FailureMessage = null;
                    row.Body = null;
                    row.AttemptCount++;
                    row.LastAttemptOn = completion.CompletedOn;
                }
            }
        }

        public void CompleteFailure(DeliveryFailure failure)
        {
            if (ThrowOnCompleteFailure is object)
            {
                throw ThrowOnCompleteFailure;
            }

            lock (_gate)
            {
                if (!_dedup.TryGetValue((failure.WebhookId, failure.KeyHash), out DedupRow? entry) ||
                    entry.ClaimToken != failure.ClaimToken)
                {
                    return;
                }

                entry.Status = DeliveryStatus.Pending;
                entry.LastSeenOn = failure.FailedOn;

                if (failure.DeliveryId.HasValue)
                {
                    DeliveryRow row = FindDeliveryLocked(failure.DeliveryId.Value);
                    row.Status = DeliveryStatus.Pending;
                    row.FailureMessage = failure.FailureMessage;
                    row.TraceIdentifier = failure.TraceIdentifier;
                    row.Body = failure.Body;
                    row.AttemptCount++;
                    row.LastAttemptOn = failure.FailedOn;
                }
            }
        }

        public void ReleaseClaim(DeliveryRelease release)
        {
            if (ThrowOnReleaseClaim is object)
            {
                throw ThrowOnReleaseClaim;
            }

            lock (_gate)
            {
                (Guid, string) pk = (release.WebhookId, release.KeyHash);
                if (!_dedup.TryGetValue(pk, out DedupRow? entry) || entry.ClaimToken != release.ClaimToken)
                {
                    return;
                }

                if (release.ReclaimedPending)
                {
                    entry.Status = DeliveryStatus.Pending;
                    if (release.DeliveryId.HasValue)
                    {
                        DeliveryRow row = FindDeliveryLocked(release.DeliveryId.Value);
                        if (row.Status == DeliveryStatus.Processing)
                        {
                            row.Status = DeliveryStatus.Pending;
                        }
                    }

                    return;
                }

                _dedup.Remove(pk);
                if (release.DeliveryId.HasValue)
                {
                    _deliveries.RemoveAll(row => row.Id == release.DeliveryId.Value && row.Status == DeliveryStatus.Processing);
                }
            }
        }

        public void RecordDuplicate(DuplicateDeliveryRecord record)
        {
            if (ThrowOnRecordDuplicate is object)
            {
                throw ThrowOnRecordDuplicate;
            }

            lock (_gate)
            {
                if (_dedup.TryGetValue((record.WebhookId, record.Key.KeyHash), out DedupRow? entry))
                {
                    entry.DuplicateCount++;
                    entry.LastSeenOn = record.ReceivedOn;
                }

                _deliveries.Add(new DeliveryRow
                {
                    Id = ++_nextId,
                    WebhookId = record.WebhookId,
                    KeyHash = record.Key.KeyHash,
                    Source = record.Key.Source,
                    DisplayKey = record.Key.DisplayKey,
                    Status = record.DuplicateStatus,
                    OriginalDeliveryId = record.OriginalDeliveryId,
                    ReceivedOn = record.ReceivedOn,
                    TraceIdentifier = record.TraceIdentifier,
                    Body = record.Body,
                });
            }
        }

        public void SaveUnkeyedFailure(UnkeyedFailureRecord record)
        {
            lock (_gate)
            {
                _deliveries.Add(new DeliveryRow
                {
                    Id = ++_nextId,
                    WebhookId = record.WebhookId,
                    Status = DeliveryStatus.Pending,
                    ReceivedOn = record.ReceivedOn,
                    AttemptCount = 1,
                    LastAttemptOn = record.ReceivedOn,
                    TraceIdentifier = record.TraceIdentifier,
                    FailureMessage = record.FailureMessage,
                    Body = record.Body,
                });
            }
        }

        internal void SimulateManualReplaySucceeded(int deliveryId, DateTimeOffset completedOn, TimeSpan window)
        {
            lock (_gate)
            {
                DeliveryRow row = FindDeliveryLocked(deliveryId);
                row.Status = DeliveryStatus.Succeeded;
                row.FailureMessage = null;
                row.Body = null;
                row.AttemptCount++;
                row.LastAttemptOn = completedOn;

                if (row.KeyHash is object && _dedup.TryGetValue((row.WebhookId, row.KeyHash), out DedupRow? entry) &&
                    entry.DeliveryId == deliveryId)
                {
                    entry.Status = DeliveryStatus.Succeeded;
                    entry.ClaimToken = Guid.NewGuid();
                    entry.ExpiresOn = completedOn.Add(window);
                    entry.LastSeenOn = completedOn;
                }
            }
        }

        internal void SimulateDiscard(int deliveryId, DateTimeOffset discardedOn, TimeSpan window)
        {
            lock (_gate)
            {
                DeliveryRow row = FindDeliveryLocked(deliveryId);
                bool wasPending = row.Status == DeliveryStatus.Pending;
                row.Status = DeliveryStatus.Discarded;

                if (wasPending && row.KeyHash is object &&
                    _dedup.TryGetValue((row.WebhookId, row.KeyHash), out DedupRow? entry) &&
                    entry.DeliveryId == deliveryId)
                {
                    entry.Status = DeliveryStatus.Discarded;
                    entry.ExpiresOn = discardedOn.Add(window);
                    entry.LastSeenOn = discardedOn;
                }
            }
        }

        private DeliveryRow CreateDeliveryRow(DeliveryClaimRequest request, DeliveryStatus status)
        {
            DeliveryRow row = new DeliveryRow
            {
                Id = ++_nextId,
                WebhookId = request.WebhookId,
                KeyHash = request.Key.KeyHash,
                Source = request.Key.Source,
                DisplayKey = request.Key.DisplayKey,
                Status = status,
                ReceivedOn = request.ReceivedOn,
                TraceIdentifier = request.TraceIdentifier,
                Body = request.Body,
            };

            _deliveries.Add(row);
            return row;
        }

        private DeliveryRow FindDeliveryLocked(int id) => _deliveries.Single(row => row.Id == id);

        internal sealed class DedupRow
        {
            public Guid WebhookId { get; set; }

            public string KeyHash { get; set; } = string.Empty;

            public DeduplicationKeySource Source { get; set; }

            public string DisplayKey { get; set; } = string.Empty;

            public DeliveryStatus Status { get; set; }

            public Guid ClaimToken { get; set; }

            public DateTimeOffset ClaimedOn { get; set; }

            public DateTimeOffset ExpiresOn { get; set; }

            public DateTimeOffset LastSeenOn { get; set; }

            public int DuplicateCount { get; set; }

            public int? DeliveryId { get; set; }
        }

        internal sealed class DeliveryRow
        {
            public int Id { get; set; }

            public Guid WebhookId { get; set; }

            public string? KeyHash { get; set; }

            public DeduplicationKeySource? Source { get; set; }

            public string? DisplayKey { get; set; }

            public DeliveryStatus Status { get; set; }

            public int? OriginalDeliveryId { get; set; }

            public int AttemptCount { get; set; }

            public DateTimeOffset ReceivedOn { get; set; }

            public DateTimeOffset? LastAttemptOn { get; set; }

            public string? TraceIdentifier { get; set; }

            public string? FailureMessage { get; set; }

            public byte[]? Body { get; set; }
        }
    }
}
