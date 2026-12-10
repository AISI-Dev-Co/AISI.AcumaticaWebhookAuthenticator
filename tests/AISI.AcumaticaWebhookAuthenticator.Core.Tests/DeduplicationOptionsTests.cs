// Copyright (c) 2026 AISI Dev Co. Licensed under the MIT License.

using System;
using AISI.AcumaticaWebhookAuthenticator.Deduplication;
using Xunit;

namespace AISI.AcumaticaWebhookAuthenticator.Tests
{
    public class DeduplicationOptionsTests
    {
        [Theory]
        [InlineData("X-Shopify-Webhook-Id")]
        [InlineData("X-GitHub-Delivery")]
        [InlineData("webhook-id")]
        [InlineData("svix-id")]
        [InlineData("  X-Custom_ID.1  ")]
        public void ValidHeaderNamesAreAcceptedAndTrimmed(string headerName)
        {
            DeduplicationOptions options = new DeduplicationOptions(
                headerName,
                TimeSpan.FromHours(24),
                TimeSpan.FromMinutes(10));

            Assert.Equal(headerName.Trim(), options.IdHeaderName);
            Assert.True(DeduplicationOptions.IsValidHeaderName(headerName));
        }

        [Theory]
        [InlineData("X-Header:")]
        [InlineData("X Header")]
        [InlineData("X-Header\r\nInjected: 1")]
        [InlineData("X-Header\nBad")]
        [InlineData("X-Header/Slash")]
        [InlineData("X-Header=Eq")]
        [InlineData("X-Header@At")]
        public void MalformedHeaderNamesAreRejected(string headerName)
        {
            Assert.False(DeduplicationOptions.IsValidHeaderName(headerName));
            Assert.Throws<ArgumentException>(() =>
                new DeduplicationOptions(headerName, TimeSpan.FromHours(24), TimeSpan.FromMinutes(10)));
        }

        [Fact]
        public void OverlongHeaderNameIsRejected()
        {
            string tooLong = new string('A', DeduplicationOptions.MaxIdHeaderLength + 1);

            Assert.False(DeduplicationOptions.IsValidHeaderName(tooLong));
            Assert.Throws<ArgumentException>(() =>
                new DeduplicationOptions(tooLong, TimeSpan.FromHours(24), TimeSpan.FromMinutes(10)));
        }

        [Theory]
        [InlineData(null)]
        [InlineData("")]
        [InlineData("   ")]
        public void BlankHeaderNormalizesToNull(string? headerName)
        {
            DeduplicationOptions options = new DeduplicationOptions(
                headerName,
                TimeSpan.FromHours(72),
                TimeSpan.FromMinutes(15));

            Assert.Null(options.IdHeaderName);
        }

        [Fact]
        public void ZeroWindowsAreAllowedToDisableDeduplicationModes()
        {
            DeduplicationOptions options = new DeduplicationOptions(
                "X-Shopify-Webhook-Id",
                TimeSpan.Zero,
                TimeSpan.Zero);

            Assert.Equal(TimeSpan.Zero, options.IdWindow);
            Assert.Equal(TimeSpan.Zero, options.BodyHashWindow);
        }

        [Fact]
        public void NegativeWindowsAndNonPositiveLeaseAreRejected()
        {
            Assert.Throws<ArgumentOutOfRangeException>(() =>
                new DeduplicationOptions(null, TimeSpan.FromSeconds(-1), TimeSpan.FromMinutes(15)));

            Assert.Throws<ArgumentOutOfRangeException>(() =>
                new DeduplicationOptions(null, TimeSpan.FromHours(1), TimeSpan.FromSeconds(-1)));

            Assert.Throws<ArgumentOutOfRangeException>(() =>
                new DeduplicationOptions(null, TimeSpan.FromHours(1), TimeSpan.FromMinutes(15), TimeSpan.Zero));

            Assert.Throws<ArgumentOutOfRangeException>(() =>
                new DeduplicationOptions(null, TimeSpan.FromHours(1), TimeSpan.FromMinutes(15), TimeSpan.FromSeconds(-5)));

            Assert.Throws<ArgumentOutOfRangeException>(() =>
                new DeduplicationOptions(null, TimeSpan.FromHours(1), TimeSpan.FromMinutes(15), failureResponse: (FailureResponseMode)99));
        }

        [Fact]
        public void FailureResponseDefaultsToAccepted202AndSupports500()
        {
            Assert.Equal(FailureResponseMode.Accepted202, DeduplicationOptions.Default.FailureResponse);
            Assert.Equal(FailureResponseMode.Accepted202, DeduplicationOptions.Disabled.FailureResponse);
            Assert.Equal(TimeSpan.Zero, DeduplicationOptions.Disabled.IdWindow);
            Assert.Equal(TimeSpan.Zero, DeduplicationOptions.Disabled.BodyHashWindow);

            var serverError = new DeduplicationOptions(
                null,
                TimeSpan.FromHours(1),
                TimeSpan.FromMinutes(5),
                failureResponse: FailureResponseMode.ServerError500);
            Assert.Equal(FailureResponseMode.ServerError500, serverError.FailureResponse);
        }
    }
}
