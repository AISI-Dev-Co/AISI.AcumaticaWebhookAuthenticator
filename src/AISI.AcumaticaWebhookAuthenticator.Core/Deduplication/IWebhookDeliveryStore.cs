// Copyright (c) 2026 AISI Dev Co. Licensed under the MIT License.

using System;

namespace AISI.AcumaticaWebhookAuthenticator.Deduplication
{
    /// <summary>Persistence boundary for atomic webhook delivery claims, completions, and duplicate records.</summary>
    public interface IWebhookDeliveryStore
    {
        DeliveryClaimResult TryClaim(DeliveryClaimRequest request);

        void CompleteSuccess(DeliveryCompletion completion);

        void CompleteFailure(DeliveryFailure failure);

        void ReleaseClaim(DeliveryRelease release);

        void RecordDuplicate(DuplicateDeliveryRecord record);

        void SaveUnkeyedFailure(UnkeyedFailureRecord record);
    }

    public enum DeliveryClaimOutcome
    {
        Claimed = 1,
        AlreadyCompleted = 2,
        InProgress = 3,
    }

    public sealed class DeliveryClaimRequest
    {
        public DeliveryClaimRequest(
            Guid webhookId,
            DeduplicationKey key,
            DateTimeOffset receivedOn,
            TimeSpan processingLease,
            string handlerTypeName,
            string? traceIdentifier,
            string? method,
            string? contentType,
            byte[] body)
        {
            WebhookId = webhookId;
            Key = key ?? throw new ArgumentNullException(nameof(key));
            ReceivedOn = receivedOn;
            ProcessingLease = processingLease;
            HandlerTypeName = handlerTypeName ?? throw new ArgumentNullException(nameof(handlerTypeName));
            TraceIdentifier = traceIdentifier;
            Method = method;
            ContentType = contentType;
            Body = body ?? throw new ArgumentNullException(nameof(body));
        }

        public Guid WebhookId { get; }

        public DeduplicationKey Key { get; }

        public DateTimeOffset ReceivedOn { get; }

        public TimeSpan ProcessingLease { get; }

        public string HandlerTypeName { get; }

        public string? TraceIdentifier { get; }

        public string? Method { get; }

        public string? ContentType { get; }

        public byte[] Body { get; }
    }

    public readonly struct DeliveryClaimResult
    {
        private DeliveryClaimResult(
            DeliveryClaimOutcome outcome,
            Guid claimToken,
            int? deliveryId,
            bool reclaimedPending,
            DeliveryStatus? existingStatus)
        {
            Outcome = outcome;
            ClaimToken = claimToken;
            DeliveryId = deliveryId;
            ReclaimedPending = reclaimedPending;
            ExistingStatus = existingStatus;
        }

        public DeliveryClaimOutcome Outcome { get; }

        public Guid ClaimToken { get; }

        public int? DeliveryId { get; }

        public bool ReclaimedPending { get; }

        public DeliveryStatus? ExistingStatus { get; }

        public static DeliveryClaimResult Claimed(Guid claimToken, int? deliveryId, bool reclaimedPending) =>
            new DeliveryClaimResult(DeliveryClaimOutcome.Claimed, claimToken, deliveryId, reclaimedPending, null);

        public static DeliveryClaimResult AlreadyCompleted(int? originalDeliveryId, DeliveryStatus existingStatus) =>
            new DeliveryClaimResult(DeliveryClaimOutcome.AlreadyCompleted, Guid.Empty, originalDeliveryId, false, existingStatus);

        public static DeliveryClaimResult InProgress() =>
            new DeliveryClaimResult(DeliveryClaimOutcome.InProgress, Guid.Empty, null, false, DeliveryStatus.Processing);
    }

    public sealed class DeliveryCompletion
    {
        public DeliveryCompletion(
            Guid webhookId,
            string keyHash,
            Guid claimToken,
            int? deliveryId,
            DateTimeOffset completedOn,
            TimeSpan window)
        {
            WebhookId = webhookId;
            KeyHash = keyHash ?? throw new ArgumentNullException(nameof(keyHash));
            ClaimToken = claimToken;
            DeliveryId = deliveryId;
            CompletedOn = completedOn;
            Window = window;
        }

        public Guid WebhookId { get; }

        public string KeyHash { get; }

        public Guid ClaimToken { get; }

        public int? DeliveryId { get; }

        public DateTimeOffset CompletedOn { get; }

        public TimeSpan Window { get; }
    }

    public sealed class DeliveryFailure
    {
        public DeliveryFailure(
            Guid webhookId,
            string keyHash,
            Guid claimToken,
            int? deliveryId,
            DateTimeOffset failedOn,
            string? traceIdentifier,
            string failureMessage,
            byte[] body)
        {
            WebhookId = webhookId;
            KeyHash = keyHash ?? throw new ArgumentNullException(nameof(keyHash));
            ClaimToken = claimToken;
            DeliveryId = deliveryId;
            FailedOn = failedOn;
            TraceIdentifier = traceIdentifier;
            FailureMessage = failureMessage ?? string.Empty;
            Body = body ?? throw new ArgumentNullException(nameof(body));
        }

        public Guid WebhookId { get; }

        public string KeyHash { get; }

        public Guid ClaimToken { get; }

        public int? DeliveryId { get; }

        public DateTimeOffset FailedOn { get; }

        public string? TraceIdentifier { get; }

        public string FailureMessage { get; }

        public byte[] Body { get; }
    }

    public sealed class DeliveryRelease
    {
        public DeliveryRelease(
            Guid webhookId,
            string keyHash,
            Guid claimToken,
            int? deliveryId,
            bool reclaimedPending)
        {
            WebhookId = webhookId;
            KeyHash = keyHash ?? throw new ArgumentNullException(nameof(keyHash));
            ClaimToken = claimToken;
            DeliveryId = deliveryId;
            ReclaimedPending = reclaimedPending;
        }

        public Guid WebhookId { get; }

        public string KeyHash { get; }

        public Guid ClaimToken { get; }

        public int? DeliveryId { get; }

        public bool ReclaimedPending { get; }
    }

    public sealed class DuplicateDeliveryRecord
    {
        public DuplicateDeliveryRecord(
            Guid webhookId,
            DeduplicationKey key,
            DeliveryStatus duplicateStatus,
            int? originalDeliveryId,
            DateTimeOffset receivedOn,
            string handlerTypeName,
            string? traceIdentifier,
            string? method,
            string? contentType,
            byte[]? body)
        {
            WebhookId = webhookId;
            Key = key ?? throw new ArgumentNullException(nameof(key));
            DuplicateStatus = duplicateStatus;
            OriginalDeliveryId = originalDeliveryId;
            ReceivedOn = receivedOn;
            HandlerTypeName = handlerTypeName ?? throw new ArgumentNullException(nameof(handlerTypeName));
            TraceIdentifier = traceIdentifier;
            Method = method;
            ContentType = contentType;
            Body = body;
        }

        public Guid WebhookId { get; }

        public DeduplicationKey Key { get; }

        public DeliveryStatus DuplicateStatus { get; }

        public int? OriginalDeliveryId { get; }

        public DateTimeOffset ReceivedOn { get; }

        public string HandlerTypeName { get; }

        public string? TraceIdentifier { get; }

        public string? Method { get; }

        public string? ContentType { get; }

        public byte[]? Body { get; }
    }

    public sealed class UnkeyedFailureRecord
    {
        public UnkeyedFailureRecord(
            Guid webhookId,
            DateTimeOffset receivedOn,
            string handlerTypeName,
            string? traceIdentifier,
            string? method,
            string? contentType,
            byte[] body,
            string failureMessage)
        {
            WebhookId = webhookId;
            ReceivedOn = receivedOn;
            HandlerTypeName = handlerTypeName ?? throw new ArgumentNullException(nameof(handlerTypeName));
            TraceIdentifier = traceIdentifier;
            Method = method;
            ContentType = contentType;
            Body = body ?? throw new ArgumentNullException(nameof(body));
            FailureMessage = failureMessage ?? string.Empty;
        }

        public Guid WebhookId { get; }

        public DateTimeOffset ReceivedOn { get; }

        public string HandlerTypeName { get; }

        public string? TraceIdentifier { get; }

        public string? Method { get; }

        public string? ContentType { get; }

        public byte[] Body { get; }

        public string FailureMessage { get; }
    }
}
