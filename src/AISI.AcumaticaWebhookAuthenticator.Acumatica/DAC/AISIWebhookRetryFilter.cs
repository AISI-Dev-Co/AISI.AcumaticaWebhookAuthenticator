// Copyright (c) 2026 AISI Dev Co. Licensed under the MIT License.

using System;
using PX.Data;
using PX.Data.BQL;
using WebHook = PX.Api.Webhooks.DAC.WebHook;

namespace AISI.AcumaticaWebhookAuthenticator.Acumatica.DAC
{
    /// <summary>Filter header for the Webhook Retries screen (AS301010).</summary>
    [Serializable]
    [PXCacheName("Webhook Retry Filter")]
    public class AISIWebhookRetryFilter : PXBqlTable, IBqlTable
    {
        #region Constants
        public const string StatusAll = "A";

        public class statusAll : BqlString.Constant<statusAll>
        {
            public statusAll() : base(StatusAll)
            {
            }
        }
        #endregion

        #region Status
        // Defaults to Pending so opening AS301010 or invoking the graph from code preserves the failure-retry view.
        [PXString(1, IsFixed = true, IsUnicode = false)]
        [PXUnboundDefault(AISIWebhookRetry.StatusPending)]
        [PXStringList(
            new[]
            {
                AISIWebhookRetry.StatusPending,
                AISIWebhookRetry.StatusSuspectedDuplicate,
                AISIWebhookRetry.StatusDuplicate,
                AISIWebhookRetry.StatusProcessing,
                AISIWebhookRetry.StatusSucceeded,
                AISIWebhookRetry.StatusDiscarded,
                StatusAll,
            },
            new[]
            {
                Messages.RetryStatusPending,
                Messages.RetryStatusSuspectedDuplicate,
                Messages.RetryStatusDuplicate,
                Messages.RetryStatusProcessing,
                Messages.RetryStatusSucceeded,
                Messages.RetryStatusDiscarded,
                Messages.RetryStatusAll,
            })]
        [PXUIField(DisplayName = "Status")]
        public virtual string? Status { get; set; }
        public abstract class status : BqlString.Field<status> { }
        #endregion

        #region WebHookID
        [PXGuid]
        [PXUIField(DisplayName = "Webhook")]
        [PXSelector(
            typeof(Search<WebHook.webHookID>),
            SubstituteKey = typeof(WebHook.name),
            DescriptionField = typeof(WebHook.handler))]
        public virtual Guid? WebHookID { get; set; }
        public abstract class webHookID : BqlGuid.Field<webHookID> { }
        #endregion
    }
}
