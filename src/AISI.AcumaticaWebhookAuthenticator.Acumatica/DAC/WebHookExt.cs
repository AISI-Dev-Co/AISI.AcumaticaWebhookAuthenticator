// Copyright (c) 2026 AISI Dev Co. Licensed under the MIT License.

using System;
using AISI.AcumaticaWebhookAuthenticator.Deduplication;
using PX.Api.Webhooks.DAC;
using PX.Data;
using PX.Data.BQL;

namespace AISI.AcumaticaWebhookAuthenticator.Acumatica.DAC
{
    /// <summary>Deduplication and failure-response settings stored on Acumatica's Webhooks screen (SM304000).</summary>
    public sealed class WebHookExt : PXCacheExtension<WebHook>
    {
        public static bool IsActive() => true;

        #region Constants
        public const string FailureResponseAccepted = "A";
        public const string FailureResponseServerError = "E";

        public static FailureResponseMode ToFailureResponseMode(string? code) =>
            string.Equals(code, FailureResponseServerError, StringComparison.Ordinal)
                ? FailureResponseMode.ServerError500
                : FailureResponseMode.Accepted202;
        #endregion

        #region UsrUseDefaultDedup
        // Opt-in so pre-existing webhooks with NULL columns are never silently deduplicated after upgrade.
        [PXDBBool]
        [PXDefault(false, PersistingCheck = PXPersistingCheck.Nothing)]
        [PXUIField(DisplayName = "Use Default: 72h ID / 15-min SHA-256")]
        public bool? UsrUseDefaultDedup { get; set; }
        public abstract class usrUseDefaultDedup : BqlBool.Field<usrUseDefaultDedup> { }
        #endregion

        #region UsrDeduplicationHeader
        [PXDBString(DeduplicationOptions.MaxIdHeaderLength, IsUnicode = false)]
        [PXUIField(DisplayName = "Webhook ID Header")]
        public string? UsrDeduplicationHeader { get; set; }
        public abstract class usrDeduplicationHeader : BqlString.Field<usrDeduplicationHeader> { }
        #endregion

        #region UsrIdDedupWindowHours
        [PXDBInt(MinValue = 0, MaxValue = DeduplicationOptions.MaxIdWindowHours)]
        [PXUIField(DisplayName = "ID Dedup Window (Hours)")]
        public int? UsrIdDedupWindowHours { get; set; }
        public abstract class usrIdDedupWindowHours : BqlInt.Field<usrIdDedupWindowHours> { }
        #endregion

        #region UsrBodyHashDedupWindowMinutes
        [PXDBInt(MinValue = 0, MaxValue = DeduplicationOptions.MaxBodyHashWindowMinutes)]
        [PXUIField(DisplayName = "Body Hash Window (Minutes)")]
        public int? UsrBodyHashDedupWindowMinutes { get; set; }
        public abstract class usrBodyHashDedupWindowMinutes : BqlInt.Field<usrBodyHashDedupWindowMinutes> { }
        #endregion

        #region UsrFailureResponse
        [PXDBString(1, IsFixed = true, IsUnicode = false)]
        [PXDefault(FailureResponseAccepted, PersistingCheck = PXPersistingCheck.Nothing)]
        [PXStringList(
            new[] { FailureResponseAccepted, FailureResponseServerError },
            new[] { Messages.FailureResponseAccepted, Messages.FailureResponseServerError })]
        [PXUIField(DisplayName = "Failure Response")]
        public string? UsrFailureResponse { get; set; }
        public abstract class usrFailureResponse : BqlString.Field<usrFailureResponse> { }
        #endregion
    }
}
