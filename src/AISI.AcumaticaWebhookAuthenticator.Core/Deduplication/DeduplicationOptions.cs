// Copyright (c) 2026 AISI Dev Co. Licensed under the MIT License.

using System;

namespace AISI.AcumaticaWebhookAuthenticator.Deduplication
{
    /// <summary>Per-webhook deduplication and failure-response policy snapshotted from configuration.</summary>
    public sealed class DeduplicationOptions
    {
        #region Constants
        public const int DefaultIdWindowHours = 72;
        public const int MaxIdWindowHours = 720;

        public const int DefaultBodyHashWindowMinutes = 15;
        public const int MaxBodyHashWindowMinutes = 1440;

        public const int DefaultProcessingLeaseMinutes = 5;
        public const int MaxIdHeaderLength = 64;
        public const int MaxKeyDisplayLength = 256;

        public static readonly DeduplicationOptions Default = new DeduplicationOptions(
            idHeaderName: null,
            idWindow: TimeSpan.FromHours(DefaultIdWindowHours),
            bodyHashWindow: TimeSpan.FromMinutes(DefaultBodyHashWindowMinutes),
            processingLease: TimeSpan.FromMinutes(DefaultProcessingLeaseMinutes),
            failureResponse: FailureResponseMode.Accepted202);

        public static readonly DeduplicationOptions Disabled = new DeduplicationOptions(
            idHeaderName: null,
            idWindow: TimeSpan.Zero,
            bodyHashWindow: TimeSpan.Zero,
            processingLease: TimeSpan.FromMinutes(DefaultProcessingLeaseMinutes),
            failureResponse: FailureResponseMode.Accepted202);
        #endregion

        #region Construction and state
        public DeduplicationOptions(
            string? idHeaderName,
            TimeSpan idWindow,
            TimeSpan bodyHashWindow,
            TimeSpan? processingLease = null,
            FailureResponseMode failureResponse = FailureResponseMode.Accepted202)
        {
            string? normalizedHeader = string.IsNullOrWhiteSpace(idHeaderName)
                ? null
                : idHeaderName!.Trim();

            if (normalizedHeader is object && !IsValidHeaderName(normalizedHeader))
            {
                throw new ArgumentException(
                    "The webhook ID header name must be a valid HTTP header token of at most " + MaxIdHeaderLength + " characters.",
                    nameof(idHeaderName));
            }

            if (idWindow < TimeSpan.Zero)
            {
                throw new ArgumentOutOfRangeException(nameof(idWindow), idWindow, "The ID deduplication window cannot be negative.");
            }

            if (bodyHashWindow < TimeSpan.Zero)
            {
                throw new ArgumentOutOfRangeException(nameof(bodyHashWindow), bodyHashWindow, "The body-hash deduplication window cannot be negative.");
            }

            TimeSpan lease = processingLease ?? TimeSpan.FromMinutes(DefaultProcessingLeaseMinutes);
            if (lease <= TimeSpan.Zero)
            {
                throw new ArgumentOutOfRangeException(nameof(processingLease), lease, "The processing lease must be positive.");
            }

            if (failureResponse != FailureResponseMode.Accepted202 &&
                failureResponse != FailureResponseMode.ServerError500)
            {
                throw new ArgumentOutOfRangeException(nameof(failureResponse), failureResponse, "Unknown failure response mode.");
            }

            IdHeaderName = normalizedHeader;
            IdWindow = idWindow;
            BodyHashWindow = bodyHashWindow;
            ProcessingLease = lease;
            FailureResponse = failureResponse;
        }

        public string? IdHeaderName { get; }

        public TimeSpan IdWindow { get; }

        public TimeSpan BodyHashWindow { get; }

        public TimeSpan ProcessingLease { get; }

        public FailureResponseMode FailureResponse { get; }
        #endregion

        #region Validation
        public static bool IsValidHeaderName(string? headerName)
        {
            if (string.IsNullOrWhiteSpace(headerName))
            {
                return false;
            }

            string trimmed = headerName!.Trim();
            if (trimmed.Length == 0 || trimmed.Length > MaxIdHeaderLength)
            {
                return false;
            }

            // RFC 7230 token characters prevent malformed or injected header names from silently failing every lookup.
            for (int i = 0; i < trimmed.Length; i++)
            {
                if (!IsTokenChar(trimmed[i]))
                {
                    return false;
                }
            }

            return true;
        }

        private static bool IsTokenChar(char c)
        {
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))
            {
                return true;
            }

            switch (c)
            {
                case '!':
                case '#':
                case '$':
                case '%':
                case '&':
                case '\'':
                case '*':
                case '+':
                case '-':
                case '.':
                case '^':
                case '_':
                case '`':
                case '|':
                case '~':
                    return true;
                default:
                    return false;
            }
        }
        #endregion
    }
}
