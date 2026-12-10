// Copyright (c) 2026 AISI Dev Co. Licensed under the MIT License.

namespace AISI.AcumaticaWebhookAuthenticator.Deduplication
{
    /// <summary>Lifecycle state of a tracked webhook delivery.</summary>
    public enum DeliveryStatus
    {
        Processing = 1,
        Pending = 2,
        Succeeded = 3,
        Discarded = 4,
        Duplicate = 5,
        SuspectedDuplicate = 6,
    }
}
