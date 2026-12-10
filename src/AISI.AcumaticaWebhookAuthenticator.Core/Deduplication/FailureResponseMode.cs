// Copyright (c) 2026 AISI Dev Co. Licensed under the MIT License.

namespace AISI.AcumaticaWebhookAuthenticator.Deduplication
{
    /// <summary>HTTP status returned to the sender after a verified request fails in processing and is saved for retry.</summary>
    public enum FailureResponseMode
    {
        Accepted202 = 1,
        ServerError500 = 2,
    }
}
