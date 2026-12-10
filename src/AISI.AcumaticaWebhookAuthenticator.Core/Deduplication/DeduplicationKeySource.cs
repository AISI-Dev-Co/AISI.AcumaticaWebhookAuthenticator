// Copyright (c) 2026 AISI Dev Co. Licensed under the MIT License.

namespace AISI.AcumaticaWebhookAuthenticator.Deduplication
{
    /// <summary>How a delivery's deduplication key was derived.</summary>
    public enum DeduplicationKeySource
    {
        Handler = 1,
        IdHeader = 2,
        BodyHash = 3,
        BodyHashHeaderMissing = 4,
    }
}
