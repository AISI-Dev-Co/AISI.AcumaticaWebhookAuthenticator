// Copyright (c) 2026 AISI Dev Co. Licensed under the MIT License.

using PX.Common;

namespace AISI.AcumaticaWebhookAuthenticator.Acumatica
{
    [PXLocalizable]
    public static class Messages
    {
        #region Secret validation
        public const string SecretTooLong =
            "{0} cannot exceed {1} characters; it is {2}. It was not saved - a truncated secret would never verify.";

        public const string SecretNotDecodable = "{0} does not match the selected secret encoding. {1}";
        #endregion

        #region Allowlist validation
        public const string AllowlistInvalid = "The IP allowlist is not valid: {0}";

        public const string AllowlistEmpty =
            "The allowlist contains no entries. Leave the field blank for no IP restriction.";
        #endregion

        #region Rotation
        public const string RotatingSecretNeedsExpiry =
            "A rotating secret requires an end date; without one the retired secret would be accepted forever.";

        public const string RotationExpiryNeedsSecret =
            "A rotation end date is set but there is no rotating secret to expire.";

        public const string SelectWebhookFirst = "Select a webhook first.";

        public const string SaveBeforeRotating = "Save or cancel your changes before rotating the secret.";

        public const string NothingToRotate = "There is no saved secret to rotate. Use Generate Secret instead.";

        public const string RotationInProgress =
            "A rotation is already in progress until {0:u}. Wait for it to end, or clear the rotating secret, before rotating again.";
        #endregion

        #region Secret encoding labels
        public const string EncodingUtf8 = "Text (UTF-8)";

        public const string EncodingBase64 = "Base64";

        public const string EncodingHex = "Hex";

        public const string EncodingStandardWebhooks = "Standard Webhooks (whsec_)";
        #endregion

        #region Deduplication validation
        public const string DeduplicationHeaderInvalid =
            "The webhook ID header must be a valid HTTP header name (token characters only, up to 64 characters).";

        public const string FailureResponseAccepted = "202 Accepted (Retry in Acumatica)";

        public const string FailureResponseServerError = "500 Server Error (Sender Retries)";
        #endregion

        #region Retries
        public const string RetryNotSaved = "The webhook retry row could not be saved.";

        public const string RetryMissing = "Webhook delivery {0} was not found.";

        public const string RetryHandlerMissing =
            "Handler type {0} is not loaded. Publish the customization that contains it, then retry.";

        public const string RetryHandlerInvalid = "Type {0} is not an authenticated webhook handler with a public parameterless constructor.";

        public const string RetryNotPending = "Webhook delivery {0} is no longer actionable; refresh the screen.";

        public const string RetryInProgress = "Webhook delivery {0} is currently being processed; refresh the screen.";

        public const string RetryReturnedErrorStatus = "Handler returned HTTP status {0} during replay.";

        public const string SelectRetriesFirst = "Select at least one webhook delivery.";

        public const string DiscardConfirm =
            "Discard the selected webhook deliveries? They will never be retried, and the stored bodies stay in the database.";
        #endregion

        #region Retry status labels
        public const string RetryStatusPending = "Needs Processing";

        public const string RetryStatusProcessing = "Processing";

        public const string RetryStatusSucceeded = "Succeeded";

        public const string RetryStatusDiscarded = "Discarded";

        public const string RetryStatusDuplicate = "Duplicate";

        public const string RetryStatusSuspectedDuplicate = "Suspected Duplicate";

        public const string RetryStatusAll = "All";
        #endregion

        #region Key source labels
        public const string KeySourceIdHeader = "Webhook ID Header";

        public const string KeySourceHandler = "Handler Key";

        public const string KeySourceBodyHash = "Body Hash (SHA-256)";

        public const string KeySourceBodyHashHeaderMissing = "Body Hash (ID Header Missing)";
        #endregion
    }
}
