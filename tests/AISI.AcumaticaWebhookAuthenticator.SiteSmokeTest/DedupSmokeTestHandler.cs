// Copyright (c) 2026 AISI Dev Co. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using AISI.AcumaticaWebhookAuthenticator.Acumatica;
using AISI.AcumaticaWebhookAuthenticator.Authentication;
using AISI.AcumaticaWebhookAuthenticator.Configuration;
using Microsoft.Extensions.Primitives;
using PX.Api.Webhooks;

namespace AISI.AcumaticaWebhookAuthenticator.SiteSmokeTest
{
    /// <summary>Smoke-tests deduplication and retry convergence with GitHub HMAC, tracking how many times <see cref="ProcessAsync"/> executed.</summary>
    public class DedupSmokeTestHandler : AuthenticatedWebhookHandlerBase
    {
        private const string SmokeHeader = "X-Dedup-Smoke";
        private static int _processedCount;

        protected override IWebhookAuthenticator CreateAuthenticator(IWebhookSecretProvider secretProvider) =>
            new HmacAuthenticator(WebhookAuthPresets.GitHub(secretProvider));

        protected override Task ProcessAsync(AuthenticatedWebhookContext context, CancellationToken cancellation)
        {
            if (HasSmokeValue(context.Request, "fail"))
            {
                throw new InvalidOperationException("Dedup smoke: X-Dedup-Smoke=fail.");
            }

            int count = Interlocked.Increment(ref _processedCount);
            context.Response.StatusCode = 200;

            using (TextWriter writer = context.Response.CreateTextWriter())
            {
                writer.Write(
                    "{\"ok\":true,\"scheme\":\"HMAC\",\"dedupSmoke\":true,\"processedCount\":" +
                    count + ",\"bytes\":" + context.Body.Length + "}");
            }

            return Task.CompletedTask;
        }

        private static bool HasSmokeValue(WebhookRequest request, string expected)
        {
            foreach (KeyValuePair<string, StringValues> header in request.Headers)
            {
                if (!string.Equals(header.Key, SmokeHeader, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                foreach (string? value in header.Value)
                {
                    if (string.Equals(value, expected, StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }
            }

            return false;
        }
    }
}
