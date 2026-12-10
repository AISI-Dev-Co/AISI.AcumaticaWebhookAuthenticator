// Copyright (c) 2026 AISI Dev Co. Licensed under the MIT License.

using System;
using AISI.AcumaticaWebhookAuthenticator.Deduplication;
using PX.Data;
using PX.Data.BQL;
using PX.Data.ReferentialIntegrity.Attributes;
using WebHook = PX.Api.Webhooks.DAC.WebHook;

namespace AISI.AcumaticaWebhookAuthenticator.Acumatica.DAC
{
    /// <summary>Active deduplication claim and lock registry, one row per webhook registration and key hash.</summary>
    [Serializable]
    [PXCacheName("Webhook Deduplication Entry")]
    public class AISIWebhookDedup : PXBqlTable, IBqlTable
    {
        #region Keys
        public class PK : PrimaryKeyOf<AISIWebhookDedup>.By<webHookID, keyHash>
        {
            public static AISIWebhookDedup Find(
                PXGraph graph,
                Guid? webHookID,
                string? keyHash,
                PKFindOptions options = PKFindOptions.None) =>
                FindBy(graph, webHookID, keyHash, options);
        }

        public static class FK
        {
            public class WebHookRegistration : WebHook.PK.ForeignKeyOf<AISIWebhookDedup>.By<webHookID>
            {
            }
        }
        #endregion

        #region WebHookID
        [PXDBGuid(IsKey = true)]
        [PXDefault]
        public virtual Guid? WebHookID { get; set; }
        public abstract class webHookID : BqlGuid.Field<webHookID> { }
        #endregion

        #region KeyHash
        [PXDBString(Deduplication.DeduplicationKey.KeyHashLength, IsKey = true, IsFixed = true, IsUnicode = false)]
        [PXDefault]
        public virtual string? KeyHash { get; set; }
        public abstract class keyHash : BqlString.Field<keyHash> { }
        #endregion

        #region KeySource
        [PXDBString(1, IsFixed = true, IsUnicode = false)]
        [PXDefault]
        public virtual string? KeySource { get; set; }
        public abstract class keySource : BqlString.Field<keySource> { }
        #endregion

        #region DeduplicationKey
        [PXDBString(DeduplicationOptions.MaxKeyDisplayLength, IsUnicode = true)]
        public virtual string? DeduplicationKey { get; set; }
        public abstract class deduplicationKey : BqlString.Field<deduplicationKey> { }
        #endregion

        #region Status
        [PXDBString(1, IsFixed = true, IsUnicode = false)]
        [PXDefault(AISIWebhookRetry.StatusProcessing)]
        public virtual string? Status { get; set; }
        public abstract class status : BqlString.Field<status> { }
        #endregion

        #region ClaimToken
        // Fences out a stalled worker whose lease expired before it could commit its completion.
        [PXDBGuid]
        [PXDefault]
        public virtual Guid? ClaimToken { get; set; }
        public abstract class claimToken : BqlGuid.Field<claimToken> { }
        #endregion

        #region ClaimedOn
        [PXDBDateAndTime(UseTimeZone = false)]
        [PXDefault]
        public virtual DateTime? ClaimedOn { get; set; }
        public abstract class claimedOn : BqlDateTime.Field<claimedOn> { }
        #endregion

        #region ExpiresOn
        [PXDBDateAndTime(UseTimeZone = false)]
        [PXDefault]
        public virtual DateTime? ExpiresOn { get; set; }
        public abstract class expiresOn : BqlDateTime.Field<expiresOn> { }
        #endregion

        #region LastSeenOn
        [PXDBDateAndTime(UseTimeZone = false)]
        [PXDefault]
        public virtual DateTime? LastSeenOn { get; set; }
        public abstract class lastSeenOn : BqlDateTime.Field<lastSeenOn> { }
        #endregion

        #region DuplicateCount
        [PXDBInt]
        [PXDefault(0)]
        public virtual int? DuplicateCount { get; set; }
        public abstract class duplicateCount : BqlInt.Field<duplicateCount> { }
        #endregion

        #region RetryID
        [PXDBInt]
        public virtual int? RetryID { get; set; }
        public abstract class retryID : BqlInt.Field<retryID> { }
        #endregion

        #region Tstamp
        [PXDBTimestamp]
        public virtual byte[]? Tstamp { get; set; }
        public abstract class tstamp : BqlByteArray.Field<tstamp> { }
        #endregion

        #region CreatedByID
        [PXDBCreatedByID]
        public virtual Guid? CreatedByID { get; set; }
        public abstract class createdByID : BqlGuid.Field<createdByID> { }
        #endregion

        #region CreatedByScreenID
        [PXDBCreatedByScreenID]
        public virtual string? CreatedByScreenID { get; set; }
        public abstract class createdByScreenID : BqlString.Field<createdByScreenID> { }
        #endregion

        #region CreatedDateTime
        [PXDBCreatedDateTime]
        public virtual DateTime? CreatedDateTime { get; set; }
        public abstract class createdDateTime : BqlDateTime.Field<createdDateTime> { }
        #endregion

        #region LastModifiedByID
        [PXDBLastModifiedByID]
        public virtual Guid? LastModifiedByID { get; set; }
        public abstract class lastModifiedByID : BqlGuid.Field<lastModifiedByID> { }
        #endregion

        #region LastModifiedByScreenID
        [PXDBLastModifiedByScreenID]
        public virtual string? LastModifiedByScreenID { get; set; }
        public abstract class lastModifiedByScreenID : BqlString.Field<lastModifiedByScreenID> { }
        #endregion

        #region LastModifiedDateTime
        [PXDBLastModifiedDateTime]
        public virtual DateTime? LastModifiedDateTime { get; set; }
        public abstract class lastModifiedDateTime : BqlDateTime.Field<lastModifiedDateTime> { }
        #endregion
    }
}
