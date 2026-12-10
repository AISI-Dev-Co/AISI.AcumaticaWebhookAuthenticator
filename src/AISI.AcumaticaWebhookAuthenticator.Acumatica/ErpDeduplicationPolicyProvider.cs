// Copyright (c) 2026 AISI Dev Co. Licensed under the MIT License.

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Threading;
using AISI.AcumaticaWebhookAuthenticator.Acumatica.DAC;
using AISI.AcumaticaWebhookAuthenticator.Deduplication;
using PX.Api.Webhooks.DAC;
using PX.Data;
using PX.Data.BQL;
using PX.Data.BQL.Fluent;

namespace AISI.AcumaticaWebhookAuthenticator.Acumatica
{
    /// <summary>Reads per-webhook deduplication and failure-response settings from SM304000 with a short per-tenant cache.</summary>
    internal static class ErpDeduplicationPolicyProvider
    {
        #region State
        internal static readonly TimeSpan CacheDuration = TimeSpan.FromSeconds(30);

        // Keyed by tenant and webhook, because tenants copied from one another share identical WebHookIDs.
        private static readonly ConcurrentDictionary<(string Company, Guid WebhookId), Lazy<CacheEntry>> Cache =
            new ConcurrentDictionary<(string Company, Guid WebhookId), Lazy<CacheEntry>>();
        #endregion

        #region Public API
        internal static DeduplicationOptions GetPolicy(Guid webhookId)
        {
            (string, Guid) key = (PXAccess.GetCompanyName(), webhookId);

            Lazy<CacheEntry> lazy = Cache.GetOrAdd(key, CreateEntry);
            CacheEntry entry = ReadValue(key, lazy);

            if (DateTime.UtcNow - entry.FetchedOn < CacheDuration)
            {
                return entry.Options;
            }

            Lazy<CacheEntry> replacement = CreateEntry(key);
            if (!Cache.TryUpdate(key, replacement, lazy))
            {
                replacement = Cache.GetOrAdd(key, replacement);
            }

            return ReadValue(key, replacement).Options;
        }

        internal static void Invalidate(Guid webhookId)
        {
            Cache.TryRemove((PXAccess.GetCompanyName(), webhookId), out _);
        }
        #endregion

        #region Internals
        private static Lazy<CacheEntry> CreateEntry((string Company, Guid WebhookId) key) =>
            new Lazy<CacheEntry>(() => Load(key.WebhookId), LazyThreadSafetyMode.ExecutionAndPublication);

        private static CacheEntry ReadValue((string, Guid) key, Lazy<CacheEntry> lazy)
        {
            try
            {
                return lazy.Value;
            }
            catch
            {
                // Evict faulted entries so a transient database failure is not memoized until restart.
                ((ICollection<KeyValuePair<(string, Guid), Lazy<CacheEntry>>>)Cache)
                    .Remove(new KeyValuePair<(string, Guid), Lazy<CacheEntry>>(key, lazy));
                throw;
            }
        }

        private static CacheEntry Load(Guid webhookId)
        {
            PXGraph graph = PXGraph.CreateInstance<PXGraph>();
            WebHook? row = SelectFrom<WebHook>
                .Where<WebHook.webHookID.IsEqual<@P.AsGuid>>
                .View.ReadOnly.Select(graph, webhookId);

            DateTime fetchedOn = DateTime.UtcNow;

            if (row is null)
            {
                return new CacheEntry(DeduplicationOptions.Disabled, fetchedOn);
            }

            WebHookExt? ext = row.GetExtension<WebHookExt>();
            if (ext is null)
            {
                return new CacheEntry(DeduplicationOptions.Disabled, fetchedOn);
            }

            string? header = string.IsNullOrWhiteSpace(ext.UsrDeduplicationHeader)
                ? null
                : ext.UsrDeduplicationHeader!.Trim();

            if (header is object && !DeduplicationOptions.IsValidHeaderName(header))
            {
                // The database can be edited past the screen's validation; fall back rather than 500ing live traffic.
                PXTrace.WriteWarning(
                    "Webhook {0}: stored Webhook ID Header '{1}' is not a valid HTTP header name and will be ignored until fixed on SM304000.",
                    webhookId,
                    header);
                header = null;
            }

            // Pre-existing webhooks with NULL fields stay opted out until Use Default is ticked or explicit windows are entered.
            int idHours;
            int bodyMinutes;
            if (ext.UsrUseDefaultDedup == true)
            {
                idHours = DeduplicationOptions.DefaultIdWindowHours;
                bodyMinutes = DeduplicationOptions.DefaultBodyHashWindowMinutes;
            }
            else
            {
                idHours = Clamp(ext.UsrIdDedupWindowHours ?? 0, 0, DeduplicationOptions.MaxIdWindowHours);
                bodyMinutes = Clamp(ext.UsrBodyHashDedupWindowMinutes ?? 0, 0, DeduplicationOptions.MaxBodyHashWindowMinutes);
            }

            FailureResponseMode failureResponse = WebHookExt.ToFailureResponseMode(ext.UsrFailureResponse);

            DeduplicationOptions options = new DeduplicationOptions(
                header,
                TimeSpan.FromHours(idHours),
                TimeSpan.FromMinutes(bodyMinutes),
                failureResponse: failureResponse);

            return new CacheEntry(options, fetchedOn);
        }

        private static int Clamp(int value, int min, int max)
        {
            if (value < min)
            {
                return min;
            }

            return value > max ? max : value;
        }

        private sealed class CacheEntry
        {
            public CacheEntry(DeduplicationOptions options, DateTime fetchedOn)
            {
                Options = options;
                FetchedOn = fetchedOn;
            }

            public DeduplicationOptions Options { get; }

            public DateTime FetchedOn { get; }
        }
        #endregion
    }
}
