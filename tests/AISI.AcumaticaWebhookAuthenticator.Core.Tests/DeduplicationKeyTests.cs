// Copyright (c) 2026 AISI Dev Co. Licensed under the MIT License.

using System;
using System.Text;
using AISI.AcumaticaWebhookAuthenticator.Authentication;
using AISI.AcumaticaWebhookAuthenticator.Deduplication;
using Xunit;

namespace AISI.AcumaticaWebhookAuthenticator.Tests
{
    public class DeduplicationKeyTests
    {
        [Fact]
        public void HandlerOverrideTakesPrecedenceOverHeaderAndUsesIdWindow()
        {
            DeduplicationOptions options = new DeduplicationOptions(
                "X-Shopify-Webhook-Id",
                TimeSpan.FromHours(48),
                TimeSpan.FromMinutes(5));

            WebhookAuthContext request = RequestBuilder.Post()
                .WithHeader("X-Shopify-Webhook-Id", "hdr-123")
                .WithBody("{\"id\":\"evt_999\"}")
                .Build();

            DeduplicationKey? key = DeduplicationKey.Resolve(request, options, handlerKey: "  evt_999  ");

            Assert.NotNull(key);
            Assert.Equal(DeduplicationKeySource.Handler, key!.Source);
            Assert.True(key.IsExplicitId);
            Assert.Equal("evt_999", key.DisplayKey);
            Assert.Equal(TimeSpan.FromHours(48), key.Window);
            Assert.Equal(DeduplicationKey.KeyHashLength, key.KeyHash.Length);
        }

        [Fact]
        public void ConfiguredHeaderMatchesCaseInsensitivelyAndUsesIdWindow()
        {
            DeduplicationOptions options = new DeduplicationOptions(
                "X-Shopify-Webhook-Id",
                TimeSpan.FromHours(72),
                TimeSpan.FromMinutes(10));

            WebhookAuthContext request = RequestBuilder.Post()
                .WithHeader("x-shopify-webhook-id", "  wh-abc-123  ")
                .WithBody("{\"order\":1}")
                .Build();

            DeduplicationKey? key = DeduplicationKey.Resolve(request, options);

            Assert.NotNull(key);
            Assert.Equal(DeduplicationKeySource.IdHeader, key!.Source);
            Assert.True(key.IsExplicitId);
            Assert.Equal("wh-abc-123", key.DisplayKey);
            Assert.Equal(TimeSpan.FromHours(72), key.Window);
        }

        [Fact]
        public void RepeatedIdenticalHeaderValuesResolveAsOneId()
        {
            DeduplicationOptions options = new DeduplicationOptions(
                "webhook-id",
                TimeSpan.FromHours(24),
                TimeSpan.FromMinutes(10));

            WebhookAuthContext request = RequestBuilder.Post()
                .WithRepeatedHeader("webhook-id", "msg_123", "  msg_123  ", "")
                .WithBody("{}")
                .Build();

            DeduplicationKey? key = DeduplicationKey.Resolve(request, options);

            Assert.NotNull(key);
            Assert.Equal(DeduplicationKeySource.IdHeader, key!.Source);
            Assert.Equal("msg_123", key.DisplayKey);
        }

        [Fact]
        public void ConflictingHeaderValuesFallBackToBodyHashMarkedHeaderMissing()
        {
            DeduplicationOptions options = new DeduplicationOptions(
                "webhook-id",
                TimeSpan.FromHours(24),
                TimeSpan.FromMinutes(10));

            WebhookAuthContext request = RequestBuilder.Post()
                .WithRepeatedHeader("webhook-id", "msg_1", "msg_2")
                .WithBody("{\"x\":1}")
                .Build();

            DeduplicationKey? key = DeduplicationKey.Resolve(request, options);

            Assert.NotNull(key);
            Assert.Equal(DeduplicationKeySource.BodyHashHeaderMissing, key!.Source);
            Assert.False(key.IsExplicitId);
            Assert.Equal(TimeSpan.FromMinutes(10), key.Window);
            Assert.Equal(DeduplicationKey.ComputeBodyHash(Encoding.UTF8.GetBytes("{\"x\":1}")), key.DisplayKey);
        }

        [Fact]
        public void MissingConfiguredHeaderFallsBackToBodyHashAndMarksHeaderMissing()
        {
            DeduplicationOptions options = new DeduplicationOptions(
                "X-Shopify-Webhook-Id",
                TimeSpan.FromHours(72),
                TimeSpan.FromMinutes(15));

            WebhookAuthContext request = RequestBuilder.Post()
                .WithBody("{\"order\":42}")
                .Build();

            DeduplicationKey? key = DeduplicationKey.Resolve(request, options);

            Assert.NotNull(key);
            Assert.Equal(DeduplicationKeySource.BodyHashHeaderMissing, key!.Source);
            Assert.False(key.IsExplicitId);
            Assert.Equal(TimeSpan.FromMinutes(15), key.Window);
        }

        [Fact]
        public void NoHeaderConfiguredUsesBodyHashSourceAndWindow()
        {
            DeduplicationOptions options = new DeduplicationOptions(
                null,
                TimeSpan.FromHours(72),
                TimeSpan.FromMinutes(12));

            WebhookAuthContext request = RequestBuilder.Post()
                .WithBody("{\"ping\":true}")
                .Build();

            DeduplicationKey? key = DeduplicationKey.Resolve(request, options);

            Assert.NotNull(key);
            Assert.Equal(DeduplicationKeySource.BodyHash, key!.Source);
            Assert.False(key.IsExplicitId);
            Assert.Equal(TimeSpan.FromMinutes(12), key.Window);
        }

        [Fact]
        public void EmptyBodyProducesStandardSha256Digest()
        {
            WebhookAuthContext request = RequestBuilder.Post()
                .WithBodyBytes(Array.Empty<byte>())
                .Build();

            DeduplicationKey? key = DeduplicationKey.Resolve(request, DeduplicationOptions.Default);

            Assert.NotNull(key);
            Assert.Equal("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", key!.DisplayKey);
        }

        [Fact]
        public void ExplicitIdHashIsCaseSensitive()
        {
            DeduplicationOptions options = new DeduplicationOptions(
                "webhook-id",
                TimeSpan.FromHours(24),
                TimeSpan.FromMinutes(15));

            DeduplicationKey? upper = DeduplicationKey.Resolve(
                RequestBuilder.Post().WithHeader("webhook-id", "evt_AbC").Build(),
                options);

            DeduplicationKey? lower = DeduplicationKey.Resolve(
                RequestBuilder.Post().WithHeader("webhook-id", "evt_abc").Build(),
                options);

            Assert.NotNull(upper);
            Assert.NotNull(lower);
            Assert.NotEqual(upper!.KeyHash, lower!.KeyHash);
        }

        [Fact]
        public void ExplicitIdAndBodyHashNamespacesNeverCollide()
        {
            byte[] body = Encoding.UTF8.GetBytes("{\"collision\":true}");
            string bodySha = DeduplicationKey.ComputeBodyHash(body);

            DeduplicationKey? bodyKey = DeduplicationKey.Resolve(
                RequestBuilder.Post().WithBodyBytes(body).Build(),
                new DeduplicationOptions(null, TimeSpan.FromHours(24), TimeSpan.FromMinutes(15)));

            DeduplicationKey? idKey = DeduplicationKey.Resolve(
                RequestBuilder.Post().WithHeader("X-Id", bodySha).WithBodyBytes(body).Build(),
                new DeduplicationOptions("X-Id", TimeSpan.FromHours(24), TimeSpan.FromMinutes(15)));

            Assert.NotNull(bodyKey);
            Assert.NotNull(idKey);
            Assert.NotEqual(bodyKey!.KeyHash, idKey!.KeyHash);
        }

        [Fact]
        public void OverlongIdsPreserveFullHashEntropyWhileTruncatingDisplayKey()
        {
            DeduplicationOptions options = new DeduplicationOptions(
                "X-Id",
                TimeSpan.FromHours(24),
                TimeSpan.FromMinutes(15));

            string prefix = new string('x', DeduplicationOptions.MaxKeyDisplayLength + 40);
            DeduplicationKey? first = DeduplicationKey.Resolve(
                RequestBuilder.Post().WithHeader("X-Id", prefix + "A").Build(),
                options);
            DeduplicationKey? second = DeduplicationKey.Resolve(
                RequestBuilder.Post().WithHeader("X-Id", prefix + "B").Build(),
                options);

            Assert.NotNull(first);
            Assert.NotNull(second);
            Assert.Equal(DeduplicationOptions.MaxKeyDisplayLength, first!.DisplayKey.Length);
            Assert.Equal(first.DisplayKey, second!.DisplayKey);
            Assert.NotEqual(first.KeyHash, second.KeyHash);
        }

        [Fact]
        public void ZeroWindowDisablesOnlyTheMatchingKeyMode()
        {
            DeduplicationOptions noBodyHash = new DeduplicationOptions(
                "X-Id",
                TimeSpan.FromHours(24),
                TimeSpan.Zero);

            Assert.NotNull(DeduplicationKey.Resolve(
                RequestBuilder.Post().WithHeader("X-Id", "123").WithBody("{}").Build(),
                noBodyHash));

            Assert.Null(DeduplicationKey.Resolve(
                RequestBuilder.Post().WithBody("{}").Build(),
                noBodyHash));

            DeduplicationOptions noIdDedup = new DeduplicationOptions(
                "X-Id",
                TimeSpan.Zero,
                TimeSpan.FromMinutes(10));

            Assert.Null(DeduplicationKey.Resolve(
                RequestBuilder.Post().WithHeader("X-Id", "123").WithBody("{}").Build(),
                noIdDedup));

            Assert.NotNull(DeduplicationKey.Resolve(
                RequestBuilder.Post().WithBody("{}").Build(),
                noIdDedup));
        }
    }
}
