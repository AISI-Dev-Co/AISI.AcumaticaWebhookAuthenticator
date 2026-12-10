// Copyright (c) 2026 AISI Dev Co. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using AISI.AcumaticaWebhookAuthenticator.Authentication;
using AISI.AcumaticaWebhookAuthenticator.Signing;

namespace AISI.AcumaticaWebhookAuthenticator.Deduplication
{
    /// <summary>Resolved deduplication identity for a single authenticated webhook delivery.</summary>
    public sealed class DeduplicationKey
    {
        #region Constants
        public const int KeyHashLength = 64;
        private const string ExplicitIdNamespace = "id:";
        private const string BodyHashNamespace = "body:";
        #endregion

        #region Construction and state
        private DeduplicationKey(string keyHash, string displayKey, DeduplicationKeySource source, TimeSpan window)
        {
            KeyHash = keyHash;
            DisplayKey = displayKey;
            Source = source;
            Window = window;
        }

        public string KeyHash { get; }

        public string DisplayKey { get; }

        public DeduplicationKeySource Source { get; }

        public TimeSpan Window { get; }

        public bool IsExplicitId =>
            Source == DeduplicationKeySource.Handler || Source == DeduplicationKeySource.IdHeader;
        #endregion

        #region Resolution
        public static DeduplicationKey? Resolve(
            WebhookAuthContext context,
            DeduplicationOptions options,
            string? handlerKey = null)
        {
            if (context is null)
            {
                throw new ArgumentNullException(nameof(context));
            }

            if (options is null)
            {
                throw new ArgumentNullException(nameof(options));
            }

            if (!string.IsNullOrWhiteSpace(handlerKey))
            {
                return BuildExplicit(handlerKey!.Trim(), DeduplicationKeySource.Handler, options.IdWindow);
            }

            if (options.IdHeaderName is object)
            {
                if (TryExtractUnambiguousHeader(context, options.IdHeaderName, out string headerId))
                {
                    return BuildExplicit(headerId, DeduplicationKeySource.IdHeader, options.IdWindow);
                }

                return BuildBodyHash(context.Body, DeduplicationKeySource.BodyHashHeaderMissing, options.BodyHashWindow);
            }

            return BuildBodyHash(context.Body, DeduplicationKeySource.BodyHash, options.BodyHashWindow);
        }

        public static string ComputeBodyHash(byte[] body)
        {
            if (body is null)
            {
                throw new ArgumentNullException(nameof(body));
            }

            using (SHA256 sha = SHA256.Create())
            {
                return SignatureCodec.Encode(sha.ComputeHash(body), SignatureEncoding.Hex);
            }
        }

        private static DeduplicationKey? BuildExplicit(string rawKey, DeduplicationKeySource source, TimeSpan window)
        {
            if (window <= TimeSpan.Zero)
            {
                return null;
            }

            // Hashing the namespaced key enforces case sensitivity on CI SQL collations and bounds the index key width.
            string keyHash = HashUtf8(ExplicitIdNamespace + rawKey);
            string display = rawKey.Length <= DeduplicationOptions.MaxKeyDisplayLength
                ? rawKey
                : rawKey.Substring(0, DeduplicationOptions.MaxKeyDisplayLength);

            return new DeduplicationKey(keyHash, display, source, window);
        }

        private static DeduplicationKey? BuildBodyHash(byte[] body, DeduplicationKeySource source, TimeSpan window)
        {
            if (window <= TimeSpan.Zero)
            {
                return null;
            }

            string bodyHex = ComputeBodyHash(body);
            string keyHash = HashUtf8(BodyHashNamespace + bodyHex);
            return new DeduplicationKey(keyHash, bodyHex, source, window);
        }

        private static bool TryExtractUnambiguousHeader(
            WebhookAuthContext context,
            string headerName,
            out string value)
        {
            value = string.Empty;

            if (!context.TryGetHeaderValues(headerName, out IReadOnlyList<string> rawValues))
            {
                return false;
            }

            string? candidate = null;
            for (int i = 0; i < rawValues.Count; i++)
            {
                string trimmed = rawValues[i]?.Trim() ?? string.Empty;
                if (trimmed.Length == 0)
                {
                    continue;
                }

                if (candidate is null)
                {
                    candidate = trimmed;
                }
                else if (!string.Equals(candidate, trimmed, StringComparison.Ordinal))
                {
                    // Two conflicting IDs on one request cannot be disambiguated safely, so fall back to body hashing.
                    return false;
                }
            }

            if (candidate is null)
            {
                return false;
            }

            value = candidate;
            return true;
        }

        private static string HashUtf8(string text)
        {
            using (SHA256 sha = SHA256.Create())
            {
                return SignatureCodec.Encode(sha.ComputeHash(Encoding.UTF8.GetBytes(text)), SignatureEncoding.Hex);
            }
        }
        #endregion
    }
}
