// Copyright (c) 2026 AISI Dev Co. Licensed under the MIT License.

using System;
using System.Collections.Concurrent;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using AISI.AcumaticaWebhookAuthenticator.Authentication;
using AISI.AcumaticaWebhookAuthenticator.Configuration;
using AISI.AcumaticaWebhookAuthenticator.Deduplication;
using AISI.AcumaticaWebhookAuthenticator.Diagnostics;
using PX.Api.Webhooks;
using PX.Data;

namespace AISI.AcumaticaWebhookAuthenticator.Acumatica
{
    /// <summary>An <see cref="IWebhookHandler"/> that authenticates and deduplicates each request before <see cref="ProcessAsync"/> sees it.</summary>
    public abstract class AuthenticatedWebhookHandlerBase : IWebhookHandler
    {
        #region Construction and state
        // One authenticator per handler type and registration, built on first request so a misconfiguration throws every time.
        private static readonly ConcurrentDictionary<(Type HandlerType, Guid WebhookId), RegistrationEntry> Registrations =
            new ConcurrentDictionary<(Type HandlerType, Guid WebhookId), RegistrationEntry>();

        private readonly int _maxBodyLength;

        // The default matches the platform's own 1 MB cap, so only a tighter cap has any effect.
        protected AuthenticatedWebhookHandlerBase(int maxBodyLength = BoundedBodyReader.DefaultMaxLength)
        {
            if (maxBodyLength < 0)
            {
                throw new ArgumentOutOfRangeException(nameof(maxBodyLength), maxBodyLength, "The cap cannot be negative.");
            }

            _maxBodyLength = maxBodyLength;
        }
        #endregion

        #region Extension points
        /// <summary>Builds the authenticator for one webhook registration from the registration's secret provider.</summary>
        protected abstract IWebhookAuthenticator CreateAuthenticator(IWebhookSecretProvider secretProvider);

        /// <summary>Runs the business logic for an authenticated request, and again on a manual retry, so it must tolerate running twice.</summary>
        protected abstract Task ProcessAsync(AuthenticatedWebhookContext context, CancellationToken cancellation);

        /// <summary>Creates the secret provider for a registration, defaulting to the Webhook Secrets screen.</summary>
        protected virtual IWebhookSecretProvider CreateSecretProvider(Guid webhookId) =>
            new ErpSecretProvider(webhookId);

        /// <summary>Optional hook for senders whose event identifier lives in the body rather than a header.</summary>
        protected virtual string? GetDeduplicationKey(AuthenticatedWebhookContext context) => null;
        #endregion

        #region IWebhookHandler
        // No ConfigureAwait(false) in here, because Acumatica flows tenant and PXTrace context across these awaits.
        public async Task HandleAsync(WebhookContext context, CancellationToken cancellation)
        {
            if (context is null)
            {
                throw new ArgumentNullException(nameof(context));
            }

            // Body first, so an over-cap request costs no secret read.
            BoundedBodyRead read = await BoundedBodyReader.ReadAsync(
                context.Request.Body,
                _maxBodyLength,
                context.Request.ContentLength,
                cancellation);

            if (!read.WithinLimit)
            {
                PXTrace.WriteWarning(
                    "Webhook request rejected: body exceeds {0} bytes (webhook {1}, trace {2}).",
                    _maxBodyLength,
                    context.Definition.Id,
                    context.TraceIdentifier);

                WriteJsonResponse(context.Response, 413, "{\"error\":\"payload_too_large\"}");
                return;
            }

            RegistrationEntry registration = Registrations.GetOrAdd(
                (GetType(), context.Definition.Id),
                BuildRegistration);

            // Refined per request so allowlist edits take effect without rebuilding the authenticator.
            IWebhookAuthenticator authenticator =
                (registration.Provider as IAuthenticatorRefiner)?.Refine(registration.Authenticator)
                ?? registration.Authenticator;

            WebhookAuthContext authContext = WebhookRequestMapper.Map(
                context.Request,
                read.Body,
                DateTimeOffset.UtcNow,
                context.Definition.Id);

            AuthResult result;
            try
            {
                result = authenticator.Authenticate(authContext);
            }
            catch (Exception)
            {
                // Signed junk and overflowed timestamps must be 401, never 500.
                PXTrace.WriteWarning(
                    "Webhook authentication threw (scheme {0}, webhook {1}, trace {2}).",
                    authenticator.Code,
                    context.Definition.Id,
                    context.TraceIdentifier);
                result = AuthResult.Fail(AuthFailureCode.Unspecified);
            }

            if (!result.Succeeded)
            {
                // The failure reason goes to the trace only, since a sender who can tell failures apart has an oracle.
                PXTrace.WriteWarning(
                    "Webhook authentication failed: {0} (scheme {1}, webhook {2}, trace {3}).",
                    result.FailureCode,
                    authenticator.Code,
                    context.Definition.Id,
                    context.TraceIdentifier);

                WriteJsonResponse(
                    context.Response,
                    401,
                    "{\"error\":\"unauthorized\"}",
                    headerName: (authenticator as IChallengeSource)?.Challenge is object ? "WWW-Authenticate" : null,
                    headerValue: (authenticator as IChallengeSource)?.Challenge);
                return;
            }

            DeduplicationOptions dedupOptions;
            try
            {
                dedupOptions = ErpDeduplicationPolicyProvider.GetPolicy(context.Definition.Id);
            }
            catch (Exception failure)
            {
                PXTrace.WriteError(
                    "Webhook deduplication policy could not be loaded (webhook {0}, trace {1}): {2}",
                    context.Definition.Id,
                    context.TraceIdentifier,
                    failure);
                WriteJsonResponse(context.Response, 500, "{\"error\":\"processing_failed\"}");
                return;
            }

            AuthenticatedWebhookContext authenticated = new AuthenticatedWebhookContext(context, read.Body);
            WebhookDeliveryCoordinator coordinator = new WebhookDeliveryCoordinator(
                new AISIWebhookDeliveryStore(),
                onStoreError: (operation, failure) => PXTrace.WriteError(
                    "Webhook delivery store failed while {0} (webhook {1}, trace {2}): {3}",
                    operation,
                    context.Definition.Id,
                    context.TraceIdentifier,
                    failure));

            DeliveryExecutionResult delivery;
            try
            {
                delivery = await coordinator.ExecuteAsync(
                    context.Definition.Id,
                    authContext,
                    dedupOptions,
                    GetType().FullName ?? GetType().Name,
                    context.TraceIdentifier,
                    context.Request.ContentType,
                    () => GetDeduplicationKey(authenticated),
                    token => ProcessAsync(authenticated, token),
                    () => context.Response.StatusCode,
                    cancellation);
            }
            catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception failure)
            {
                // Fail closed when the dedup claim itself cannot reach the database so duplicates cannot slip through.
                PXTrace.WriteError(
                    "Webhook delivery claim failed (webhook {0}, trace {1}): {2}",
                    context.Definition.Id,
                    context.TraceIdentifier,
                    failure);
                WriteJsonResponse(context.Response, 500, "{\"error\":\"processing_failed\"}");
                return;
            }

            switch (delivery.Outcome)
            {
                case DeliveryExecutionOutcome.Duplicate:
                    WriteJsonResponse(context.Response, 200, "{\"ok\":true,\"duplicate\":true}");
                    return;

                case DeliveryExecutionOutcome.SuspectedDuplicate:
                    WriteJsonResponse(context.Response, 200, "{\"ok\":true,\"duplicate\":true,\"suspected\":true}");
                    return;

                case DeliveryExecutionOutcome.InProgress:
                    WriteJsonResponse(
                        context.Response,
                        503,
                        "{\"error\":\"processing_in_progress\"}",
                        headerName: "Retry-After",
                        headerValue: "5");
                    return;

                case DeliveryExecutionOutcome.Failed:
                    // The exception stays in the trace and on the retry row; only acknowledge 202 when the retry row actually persisted.
                    PXTrace.WriteError(
                        "Webhook processing failed (webhook {0}, trace {1}, handler {2}): {3}",
                        context.Definition.Id,
                        context.TraceIdentifier,
                        GetType().FullName,
                        delivery.Failure);

                    if (dedupOptions.FailureResponse == FailureResponseMode.Accepted202 && delivery.FailurePersisted)
                    {
                        WriteJsonResponse(context.Response, 202, "{\"accepted\":true,\"queuedForRetry\":true}");
                    }
                    else
                    {
                        WriteJsonResponse(context.Response, 500, "{\"error\":\"processing_failed\"}");
                    }

                    return;
            }
        }
        #endregion

        #region Retries
        /// <summary>Runs a stored authenticated body through <see cref="ProcessAsync"/> again without authenticating it.</summary>
        internal Task ReplayAsync(WebhookContext replay, byte[] body, CancellationToken cancellation) =>
            ProcessAsync(new AuthenticatedWebhookContext(replay, body), cancellation);
        #endregion

        #region Internals
        private RegistrationEntry BuildRegistration((Type HandlerType, Guid WebhookId) key)
        {
            IWebhookSecretProvider provider = CreateSecretProvider(key.WebhookId);

            IWebhookAuthenticator authenticator =
                CreateAuthenticator(provider)
                ?? throw new InvalidOperationException(
                    GetType().Name + ".CreateAuthenticator returned null.");

            if ((authenticator as IRequestPathDependent)?.RequiresRequestPath == true)
            {
                throw new InvalidOperationException(
                    "The " + authenticator.Code + " configuration signs the request path, but " +
                    "Acumatica's WebhookRequest does not expose one, so no request could ever " +
                    "verify. Remove the {path} token from the signed-payload template.");
            }

            return new RegistrationEntry(authenticator, provider);
        }

        private readonly struct RegistrationEntry
        {
            public RegistrationEntry(IWebhookAuthenticator authenticator, IWebhookSecretProvider provider)
            {
                Authenticator = authenticator;
                Provider = provider;
            }

            public IWebhookAuthenticator Authenticator { get; }

            public IWebhookSecretProvider Provider { get; }
        }

        private static void WriteJsonResponse(
            WebhookResponse response,
            int statusCode,
            string body,
            string? headerName = null,
            string? headerValue = null)
        {
            // Status and headers first, because the first body write flushes the head and later header writes are dropped.
            response.StatusCode = statusCode;

            if (headerName is object && headerValue is object)
            {
                response.Headers[headerName] = headerValue;
            }

            using (TextWriter writer = response.CreateTextWriter())
            {
                writer.Write(body);
            }
        }
        #endregion
    }
}
