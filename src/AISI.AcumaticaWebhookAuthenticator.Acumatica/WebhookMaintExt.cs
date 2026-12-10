// Copyright (c) 2026 AISI Dev Co. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using AISI.AcumaticaWebhookAuthenticator.Acumatica.DAC;
using AISI.AcumaticaWebhookAuthenticator.Deduplication;
using PX.Api.Webhooks.DAC;
using PX.Api.Webhooks.Graph;
using PX.Data;

namespace AISI.AcumaticaWebhookAuthenticator.Acumatica
{
    /// <summary>Validates deduplication settings, enforces Use Default behavior, and refreshes cached policy on SM304000.</summary>
    public class WebhookMaintExt : PXGraphExtension<WebhookMaint>
    {
        public static bool IsActive() => true;

        #region Events
        protected virtual void _(Events.RowSelected<WebHook> e)
        {
            if (e.Row is null)
            {
                return;
            }

            WebHookExt? ext = e.Row.GetExtension<WebHookExt>();
            bool useDefaults = ext?.UsrUseDefaultDedup == true;

            PXUIFieldAttribute.SetEnabled<WebHookExt.usrIdDedupWindowHours>(e.Cache, e.Row, !useDefaults);
            PXUIFieldAttribute.SetEnabled<WebHookExt.usrBodyHashDedupWindowMinutes>(e.Cache, e.Row, !useDefaults);
        }

        protected virtual void _(Events.FieldUpdated<WebHook, WebHookExt.usrUseDefaultDedup> e)
        {
            if (e.Row is null || e.NewValue as bool? != true)
            {
                return;
            }

            e.Cache.SetValueExt<WebHookExt.usrIdDedupWindowHours>(e.Row, DeduplicationOptions.DefaultIdWindowHours);
            e.Cache.SetValueExt<WebHookExt.usrBodyHashDedupWindowMinutes>(e.Row, DeduplicationOptions.DefaultBodyHashWindowMinutes);
        }

        protected virtual void _(Events.FieldVerifying<WebHook, WebHookExt.usrDeduplicationHeader> e)
        {
            if (!(e.NewValue is string text) || string.IsNullOrWhiteSpace(text))
            {
                return;
            }

            string trimmed = text.Trim();
            if (!DeduplicationOptions.IsValidHeaderName(trimmed))
            {
                throw new PXSetPropertyException(e.Row, Messages.DeduplicationHeaderInvalid);
            }

            e.NewValue = trimmed;
        }
        #endregion

        #region Overrides
        /// Overrides <seealso cref="PXGraph.Persist()"/>
        // Runs on Persist rather than RowPersisted so deleting dedup rows complies with PX1043.
        [PXOverride]
        public void Persist(Action base_Persist)
        {
            List<Guid> invalidated = CollectWebhookIds(Base.Webhook.Cache.Updated);
            List<Guid> deleted = CollectWebhookIds(Base.Webhook.Cache.Deleted);
            invalidated.AddRange(deleted);

            base_Persist();

            foreach (Guid webhookId in invalidated)
            {
                ErpDeduplicationPolicyProvider.Invalidate(webhookId);
            }

            foreach (Guid webhookId in deleted)
            {
                AISIWebhookDeliveryStore.DeleteEntriesForWebhook(webhookId);
            }
        }
        #endregion

        #region Internals
        private static List<Guid> CollectWebhookIds(System.Collections.IEnumerable rows)
        {
            List<Guid> ids = new List<Guid>();
            foreach (object item in rows)
            {
                if (item is WebHook webhook && webhook.WebHookID.HasValue)
                {
                    ids.Add(webhook.WebHookID.Value);
                }
            }

            return ids;
        }
        #endregion
    }
}
