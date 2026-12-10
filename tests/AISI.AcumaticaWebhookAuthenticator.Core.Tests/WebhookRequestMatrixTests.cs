// Copyright (c) 2026 AISI Dev Co. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using AISI.AcumaticaWebhookAuthenticator.Authentication;
using AISI.AcumaticaWebhookAuthenticator.Configuration;
using AISI.AcumaticaWebhookAuthenticator.Deduplication;
using AISI.AcumaticaWebhookAuthenticator.Signing;
using Xunit;

namespace AISI.AcumaticaWebhookAuthenticator.Tests
{
    public class WebhookRequestMatrixTests
    {
        private static readonly DateTimeOffset Now = new(2026, 12, 9, 8, 0, 0, TimeSpan.Zero);
        private static readonly Guid WebhookId = new("11111111-2222-3333-4444-555555555555");

        private static readonly string[] RepeatedIdenticalShopifyIds = { "sh-rep-1", "sh-rep-1" };
        private static readonly string[] ConflictingShopifyIds = { "sh-a", "sh-b" };

        private const string GitHubSecret = "gh-super-secret-2026";
        private const string GitHubOldSecret = "gh-rotating-secret-2025";
        private const string ShopifySecret = "shpss_live_9f8e7d6c5b4a3210";
        private const string ShopifyOldSecret = "shpss_prev_1234567890abcdef";
        private const string StripeSecret = "whsec_stripe_live_test_secret_2026";
        private const string StripeOldSecret = "whsec_stripe_old_test_secret_2025";
        private const string SvixSecretText = "whsec_MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
        private const string SvixOldSecretText = "whsec_ZmVkY2JhOTg3NjU0MzIxMGZlZGNiYTk4NzY1NDMyMTA=";
        private const string WooSecret = "wc-store-secret-key-2026";
        private const string JwtSecretText = "jwt-hs256-32-byte-signing-secret!!";
        private const string BasicCredential = "erp_webhook:Sup3r!Secr3t";
        private const string SharedToken = "tok_live_shared_secret_987654321";
        private const string CustomHmacSecret = "custom-hmac-sha512-signing-key-2026";

        [Fact]
        public void MatrixContainsAtLeast150UniqueCases()
        {
            List<MatrixCase> cases = BuildAllCases();
            HashSet<string> ids = new(cases.Select(c => c.Id), StringComparer.Ordinal);

            Assert.True(cases.Count >= 150, $"Expected at least 150 cases, found {cases.Count}.");
            Assert.Equal(cases.Count, ids.Count);
        }

        public static IEnumerable<object[]> MatrixCases()
        {
            foreach (MatrixCase testCase in BuildAllCases())
            {
                yield return new object[] { testCase.Id, testCase };
            }
        }

        [Theory]
        [MemberData(nameof(MatrixCases))]
        public async Task RequestMatrixExecutesEndToEnd(string caseId, MatrixCase testCase)
        {
            Assert.False(string.IsNullOrWhiteSpace(caseId));

            var store = new InMemoryWebhookDeliveryStore();
            int processedCount = 0;

            for (int stepIndex = 0; stepIndex < testCase.Steps.Count; stepIndex++)
            {
                RequestStep step = testCase.Steps[stepIndex];
                DateTimeOffset stepTime = Now.Add(step.TimeOffset);

                if (step.Action == StepAction.ManualReplaySucceeded)
                {
                    int targetId = store.Deliveries[step.TargetDeliveryIndex].Id;
                    store.SimulateManualReplaySucceeded(targetId, stepTime, testCase.DedupOptions.IdWindow);
                    continue;
                }

                if (step.Action == StepAction.Discard)
                {
                    int targetId = store.Deliveries[step.TargetDeliveryIndex].Id;
                    TimeSpan window = store.Deliveries[step.TargetDeliveryIndex].Source is DeduplicationKeySource.Handler or DeduplicationKeySource.IdHeader
                        ? testCase.DedupOptions.IdWindow
                        : testCase.DedupOptions.BodyHashWindow;
                    store.SimulateDiscard(targetId, stepTime, window);
                    continue;
                }

                if (step.Action == StepAction.ConcurrentBurst)
                {
                    await ExecuteConcurrentBurstAsync(testCase, step, store, stepTime);
                    continue;
                }

                using var bodyStream = new MemoryStream(step.Body);
                BoundedBodyRead read = await BoundedBodyReader.ReadAsync(
                    bodyStream,
                    testCase.MaxBodyLength,
                    step.DeclaredContentLength,
                    CancellationToken.None);

                if (!read.WithinLimit)
                {
                    Assert.Equal(413, step.ExpectedHttpStatus);
                    continue;
                }

                var authContext = new WebhookAuthContext(
                    read.Body,
                    step.Headers,
                    step.Method,
                    path: null,
                    receivedOn: stepTime,
                    webhookId: step.WebhookId ?? WebhookId);

                AuthResult authResult;
                try
                {
                    authResult = testCase.Authenticator.Authenticate(authContext);
                }
                catch (Exception)
                {
                    authResult = AuthResult.Fail(Diagnostics.AuthFailureCode.Unspecified);
                }

                if (!authResult.Succeeded)
                {
                    Assert.Equal(401, step.ExpectedHttpStatus);
                    continue;
                }

                var coordinator = new WebhookDeliveryCoordinator(store, () => stepTime);
                int handlerStatus = step.HandlerStatusCode;

                DeliveryExecutionResult delivery = await coordinator.ExecuteAsync(
                    step.WebhookId ?? WebhookId,
                    authContext,
                    testCase.DedupOptions,
                    testCase.HandlerName,
                    "trace-" + testCase.Id + "-" + stepIndex,
                    step.ContentType,
                    testCase.ExtractHandlerKey is null ? null : () => testCase.ExtractHandlerKey(authContext),
                    _ =>
                    {
                        processedCount++;
                        if (step.ThrowInHandler)
                        {
                            throw new InvalidOperationException("Simulated handler failure for " + testCase.Id);
                        }

                        return Task.CompletedTask;
                    },
                    () => handlerStatus,
                    CancellationToken.None);

                int actualHttpStatus = delivery.Outcome switch
                {
                    DeliveryExecutionOutcome.Succeeded => handlerStatus == 0 ? 200 : handlerStatus,
                    DeliveryExecutionOutcome.HandlerReturnedError => handlerStatus,
                    DeliveryExecutionOutcome.Duplicate => 200,
                    DeliveryExecutionOutcome.SuspectedDuplicate => 200,
                    DeliveryExecutionOutcome.InProgress => 503,
                    DeliveryExecutionOutcome.Failed =>
                        testCase.DedupOptions.FailureResponse == FailureResponseMode.Accepted202 && delivery.FailurePersisted
                            ? 202
                            : 500,
                    _ => 500,
                };

                Assert.Equal(step.ExpectedHttpStatus, actualHttpStatus);

                if (step.ExpectedOutcome.HasValue)
                {
                    Assert.Equal(step.ExpectedOutcome.Value, delivery.Outcome);
                }

                if (step.ExpectedKeySource.HasValue)
                {
                    Assert.NotNull(delivery.Key);
                    Assert.Equal(step.ExpectedKeySource.Value, delivery.Key!.Source);
                }
            }

            if (testCase.ExpectedProcessedCount.HasValue)
            {
                Assert.Equal(testCase.ExpectedProcessedCount.Value, processedCount);
            }

            if (testCase.ExpectedDeliveryCount.HasValue)
            {
                Assert.Equal(testCase.ExpectedDeliveryCount.Value, store.Deliveries.Count);
            }

            if (testCase.ExpectedFinalStatuses is object)
            {
                Assert.Equal(
                    testCase.ExpectedFinalStatuses,
                    store.Deliveries.Select(d => d.Status).ToArray());
            }
        }

        private static async Task ExecuteConcurrentBurstAsync(
            MatrixCase testCase,
            RequestStep step,
            InMemoryWebhookDeliveryStore store,
            DateTimeOffset stepTime)
        {
            var coordinator = new WebhookDeliveryCoordinator(store, () => stepTime);
            using var gate = new ManualResetEventSlim(false);
            int executed = 0;

            Task<DeliveryExecutionResult>[] tasks = Enumerable.Range(0, step.BurstWidth)
                .Select(index => Task.Run(async () =>
                {
                    gate.Wait();
                    var authContext = new WebhookAuthContext(
                        step.Body,
                        step.Headers,
                        step.Method,
                        null,
                        stepTime,
                        step.WebhookId ?? WebhookId);

                    Assert.True(testCase.Authenticator.Authenticate(authContext).Succeeded);

                    return await coordinator.ExecuteAsync(
                        step.WebhookId ?? WebhookId,
                        authContext,
                        testCase.DedupOptions,
                        testCase.HandlerName,
                        "burst-" + index,
                        step.ContentType,
                        testCase.ExtractHandlerKey is null ? null : () => testCase.ExtractHandlerKey(authContext),
                        async token =>
                        {
                            Interlocked.Increment(ref executed);
                            await Task.Delay(15, token);
                        },
                        () => 200,
                        CancellationToken.None);
                }))
                .ToArray();

            gate.Set();
            DeliveryExecutionResult[] results = await Task.WhenAll(tasks);

            Assert.Equal(1, executed);
            Assert.Equal(1, results.Count(r => r.Outcome == DeliveryExecutionOutcome.Succeeded));
            Assert.Equal(
                step.BurstWidth - 1,
                results.Count(r =>
                    r.Outcome == DeliveryExecutionOutcome.InProgress ||
                    r.Outcome == DeliveryExecutionOutcome.Duplicate ||
                    r.Outcome == DeliveryExecutionOutcome.SuspectedDuplicate));
        }

        #region Case catalog (175 distinct cases)
        private static List<MatrixCase> BuildAllCases()
        {
            var cases = new List<MatrixCase>(180);

            AddGitHubCases(cases);
            AddShopifyCases(cases);
            AddStripeCases(cases);
            AddSvixCases(cases);
            AddWooCommerceCases(cases);
            AddJwtAndAllowlistCases(cases);
            AddBasicSharedAndEncodingCases(cases);
            AddCustomHmacAndTemplateCases(cases);
            AddFallbackWindowAndLifecycleCases(cases);
            AddCustomErpPayloadCases(cases);

            return cases;
        }

        private static void AddGitHubCases(List<MatrixCase> cases)
        {
            IWebhookAuthenticator gitHubAuth = new HmacAuthenticator(WebhookAuthPresets.GitHub(
                new StaticSecretProvider(WebhookSecret.FromUtf8(GitHubSecret)
                    .WithRotatingUtf8(GitHubOldSecret, Now.AddDays(3)))));

            IWebhookAuthenticator gitHubExpiredRotation = new HmacAuthenticator(WebhookAuthPresets.GitHub(
                new StaticSecretProvider(WebhookSecret.FromUtf8(GitHubSecret)
                    .WithRotatingUtf8(GitHubOldSecret, Now.AddMinutes(-1)))));

            DeduplicationOptions gitHubDedup = new("X-GitHub-Delivery", TimeSpan.FromHours(72), TimeSpan.FromMinutes(15));

            string[] events =
            {
                "push",
                "issues",
                "pull_request",
                "release",
                "ping",
                "issue_comment",
                "workflow_run",
                "check_suite",
            };

            foreach (string evt in events)
            {
                string body = $"{{\"event\":\"{evt}\",\"repository\":{{\"full_name\":\"AISI-Dev-Co/WebhookKit\"}},\"action\":\"opened\"}}";
                int status = evt == "push" ? 202 : 200;
                cases.Add(new MatrixCase(
                    $"GH-01-{evt}",
                    "GitHubReleaseAndIssueHandler",
                    gitHubAuth,
                    gitHubDedup,
                    new[] { GitHubRequest(body, evt, $"gh-del-{evt}-001", GitHubSecret, expectedStatus: status, handlerStatus: status, expectedOutcome: DeliveryExecutionOutcome.Succeeded, expectedSource: DeduplicationKeySource.IdHeader) },
                    expectedProcessedCount: 1,
                    expectedDeliveryCount: 1));
            }

            cases.Add(new MatrixCase(
                "GH-02-StarEventReturns204AndLocksDedup",
                "GitHubReleaseAndIssueHandler",
                gitHubAuth,
                gitHubDedup,
                new[]
                {
                    GitHubRequest("{\"action\":\"created\",\"starred_at\":\"2026-12-09T08:00:00Z\"}", "star", "gh-star-1", GitHubSecret, expectedStatus: 204, handlerStatus: 204, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                    GitHubRequest("{\"action\":\"created\",\"starred_at\":\"2026-12-09T08:00:00Z\"}", "star", "gh-star-1", GitHubSecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Duplicate),
                },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 2,
                expectedFinalStatuses: new[] { DeliveryStatus.Succeeded, DeliveryStatus.Duplicate }));

            cases.Add(new MatrixCase(
                "GH-03-DuplicateDeliveryBlocked",
                "GitHubReleaseAndIssueHandler",
                gitHubAuth,
                gitHubDedup,
                new[]
                {
                    GitHubRequest("{\"ref\":\"refs/heads/main\"}", "push", "0b989ba4-242f-11e5-81e1-c7b6966d2516", GitHubSecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                    GitHubRequest("{\"ref\":\"refs/heads/main\"}", "push", "0b989ba4-242f-11e5-81e1-c7b6966d2516", GitHubSecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Duplicate, timeOffset: TimeSpan.FromMinutes(10)),
                },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 2));

            cases.Add(new MatrixCase(
                "GH-04-DistinctDeliveryIdsBothProcessed",
                "GitHubReleaseAndIssueHandler",
                gitHubAuth,
                gitHubDedup,
                new[]
                {
                    GitHubRequest("{\"ref\":\"refs/heads/main\"}", "push", "gh-guid-a", GitHubSecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                    GitHubRequest("{\"ref\":\"refs/heads/main\"}", "push", "gh-guid-b", GitHubSecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                },
                expectedProcessedCount: 2,
                expectedDeliveryCount: 2));

            cases.Add(new MatrixCase(
                "GH-05-LowercaseHeaderNameStillMatches",
                "GitHubReleaseAndIssueHandler",
                gitHubAuth,
                gitHubDedup,
                new[]
                {
                    GitHubRequest("{\"issue\":1}", "issues", "gh-case-1", GitHubSecret, headerNameOverride: "x-github-delivery", expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded, expectedSource: DeduplicationKeySource.IdHeader),
                    GitHubRequest("{\"issue\":1}", "issues", "  gh-case-1  ", GitHubSecret, headerNameOverride: "X-GITHUB-DELIVERY", expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Duplicate, expectedSource: DeduplicationKeySource.IdHeader),
                },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 2));

            cases.Add(new MatrixCase(
                "GH-06-MissingDeliveryHeaderFallsBackToSha256",
                "GitHubReleaseAndIssueHandler",
                gitHubAuth,
                gitHubDedup,
                new[]
                {
                    GitHubRequest("{\"issue\":42}", "issues", null, GitHubSecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded, expectedSource: DeduplicationKeySource.BodyHashHeaderMissing),
                    GitHubRequest("{\"issue\":42}", "issues", null, GitHubSecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.SuspectedDuplicate, expectedSource: DeduplicationKeySource.BodyHashHeaderMissing, timeOffset: TimeSpan.FromMinutes(3)),
                },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 2,
                expectedFinalStatuses: new[] { DeliveryStatus.Succeeded, DeliveryStatus.SuspectedDuplicate }));

            cases.Add(new MatrixCase(
                "GH-07-InvalidSignatureReturns401AndNeverPoisonsId",
                "GitHubReleaseAndIssueHandler",
                gitHubAuth,
                gitHubDedup,
                new[]
                {
                    GitHubRequest("{\"issue\":77}", "issues", "gh-poison-test", "wrong-secret", expectedStatus: 401),
                    GitHubRequest("{\"issue\":77}", "issues", "gh-poison-test", GitHubSecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 1));

            cases.Add(new MatrixCase(
                "GH-08-MissingPrefixReturns401",
                "GitHubReleaseAndIssueHandler",
                gitHubAuth,
                gitHubDedup,
                new[] { GitHubRequest("{\"issue\":88}", "issues", "gh-noprefix", GitHubSecret, omitPrefix: true, expectedStatus: 401) },
                expectedProcessedCount: 0,
                expectedDeliveryCount: 0));

            cases.Add(new MatrixCase(
                "GH-09-MissingSignatureHeaderReturns401",
                "GitHubReleaseAndIssueHandler",
                gitHubAuth,
                gitHubDedup,
                new[] { RawRequest("{\"issue\":89}", Headers(("X-GitHub-Delivery", "gh-nosig")), expectedStatus: 401) },
                expectedProcessedCount: 0,
                expectedDeliveryCount: 0));

            cases.Add(new MatrixCase(
                "GH-10-RotatingSecretAcceptedWithinOverlap",
                "GitHubReleaseAndIssueHandler",
                gitHubAuth,
                gitHubDedup,
                new[] { GitHubRequest("{\"release\":\"v0.4.0\"}", "release", "gh-rot-1", GitHubOldSecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded) },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 1));

            cases.Add(new MatrixCase(
                "GH-11-ExpiredRotatingSecretRejected",
                "GitHubReleaseAndIssueHandler",
                gitHubExpiredRotation,
                gitHubDedup,
                new[] { GitHubRequest("{\"release\":\"v0.4.0\"}", "release", "gh-rot-exp", GitHubOldSecret, expectedStatus: 401) },
                expectedProcessedCount: 0,
                expectedDeliveryCount: 0));

            cases.Add(new MatrixCase(
                "GH-12-OverLimitBodyReturns413AndNeverPoisonsId",
                "GitHubReleaseAndIssueHandler",
                gitHubAuth,
                gitHubDedup,
                new[]
                {
                    GitHubRequest(new string('A', 2048), "push", "gh-big-1", GitHubSecret, expectedStatus: 413),
                    GitHubRequest("{\"small\":true}", "push", "gh-big-1", GitHubSecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                },
                maxBodyLength: 1024,
                expectedProcessedCount: 1,
                expectedDeliveryCount: 1));

            cases.Add(new MatrixCase(
                "GH-13-ManualRedeliveryAfter73HoursAcceptedAgain",
                "GitHubReleaseAndIssueHandler",
                gitHubAuth,
                gitHubDedup,
                new[]
                {
                    GitHubRequest("{\"ref\":\"main\"}", "push", "gh-73h", GitHubSecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                    GitHubRequest("{\"ref\":\"main\"}", "push", "gh-73h", GitHubSecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded, timeOffset: TimeSpan.FromHours(73)),
                },
                expectedProcessedCount: 2,
                expectedDeliveryCount: 2));
        }

        private static void AddShopifyCases(List<MatrixCase> cases)
        {
            IWebhookAuthenticator shopifyAuth = new HmacAuthenticator(WebhookAuthPresets.Shopify(
                new StaticSecretProvider(WebhookSecret.FromUtf8(ShopifySecret)
                    .WithRotatingUtf8(ShopifyOldSecret, Now.AddDays(5)))));
            DeduplicationOptions shopifyDedup = new("X-Shopify-Webhook-Id", TimeSpan.FromHours(72), TimeSpan.FromMinutes(15));

            string[] topics =
            {
                "orders/create",
                "orders/paid",
                "orders/cancelled",
                "orders/updated",
                "products/update",
                "refunds/create",
                "inventory_levels/update",
                "customers/create",
            };

            foreach (string topic in topics)
            {
                string body = $"{{\"id\":1001,\"order_number\":5001,\"topic\":\"{topic}\",\"financial_status\":\"paid\",\"total_price\":\"149.95\",\"currency\":\"GBP\"}}";
                cases.Add(new MatrixCase(
                    $"SH-01-{topic.Replace('/', '-')}",
                    "ShopifyOrderSyncHandler",
                    shopifyAuth,
                    shopifyDedup,
                    new[] { ShopifyRequest(body, topic, $"sh-wh-{topic}", ShopifySecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded, expectedSource: DeduplicationKeySource.IdHeader) },
                    expectedProcessedCount: 1,
                    expectedDeliveryCount: 1));
            }

            cases.Add(new MatrixCase(
                "SH-02-RetryStormDuplicateBlocked",
                "ShopifyOrderSyncHandler",
                shopifyAuth,
                shopifyDedup,
                new[]
                {
                    ShopifyRequest("{\"id\":2001,\"order_number\":5002}", "orders/create", "sh-dup-1", ShopifySecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                    ShopifyRequest("{\"id\":2001,\"order_number\":5002}", "orders/create", "sh-dup-1", ShopifySecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Duplicate, timeOffset: TimeSpan.FromSeconds(5)),
                    ShopifyRequest("{\"id\":2001,\"order_number\":5002}", "orders/create", "sh-dup-1", ShopifySecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Duplicate, timeOffset: TimeSpan.FromMinutes(2)),
                },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 3,
                expectedFinalStatuses: new[] { DeliveryStatus.Succeeded, DeliveryStatus.Duplicate, DeliveryStatus.Duplicate }));

            cases.Add(new MatrixCase(
                "SH-03-TwoSubscriptionsSameEventIdDifferentWebhookIdBothProcess",
                "ShopifyOrderSyncHandler",
                shopifyAuth,
                shopifyDedup,
                new[]
                {
                    ShopifyRequest("{\"id\":3001}", "orders/create", "sh-sub-1", ShopifySecret, eventId: "sh-evt-shared", expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                    ShopifyRequest("{\"id\":3001}", "orders/create", "sh-sub-2", ShopifySecret, eventId: "sh-evt-shared", expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                },
                expectedProcessedCount: 2,
                expectedDeliveryCount: 2));

            cases.Add(new MatrixCase(
                "SH-04-ProxyRepeatedIdenticalWebhookIdHeaderDeduplicates",
                "ShopifyOrderSyncHandler",
                shopifyAuth,
                shopifyDedup,
                new[]
                {
                    ShopifyRequest("{\"id\":3002}", "orders/paid", "sh-rep-1", ShopifySecret, repeatIdValues: RepeatedIdenticalShopifyIds, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded, expectedSource: DeduplicationKeySource.IdHeader),
                    ShopifyRequest("{\"id\":3002}", "orders/paid", "sh-rep-1", ShopifySecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Duplicate, expectedSource: DeduplicationKeySource.IdHeader),
                },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 2));

            cases.Add(new MatrixCase(
                "SH-05-ConflictingWebhookIdHeadersFallBackToBodyHash",
                "ShopifyOrderSyncHandler",
                shopifyAuth,
                shopifyDedup,
                new[]
                {
                    ShopifyRequest("{\"id\":3003}", "orders/paid", null, ShopifySecret, repeatIdValues: ConflictingShopifyIds, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded, expectedSource: DeduplicationKeySource.BodyHashHeaderMissing),
                    ShopifyRequest("{\"id\":3003}", "orders/paid", null, ShopifySecret, repeatIdValues: ConflictingShopifyIds, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.SuspectedDuplicate, expectedSource: DeduplicationKeySource.BodyHashHeaderMissing),
                },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 2));

            cases.Add(new MatrixCase(
                "SH-06-FailedRetriesConvergeOnOnePendingRowThenRecover",
                "ShopifyOrderSyncHandler",
                shopifyAuth,
                new DeduplicationOptions("X-Shopify-Webhook-Id", TimeSpan.FromHours(72), TimeSpan.FromMinutes(15), failureResponse: FailureResponseMode.ServerError500),
                new[]
                {
                    ShopifyRequest("{\"id\":4001}", "orders/create", "sh-flaky-1", ShopifySecret, throwInHandler: true, expectedStatus: 500, expectedOutcome: DeliveryExecutionOutcome.Failed),
                    ShopifyRequest("{\"id\":4001}", "orders/create", "sh-flaky-1", ShopifySecret, throwInHandler: true, expectedStatus: 500, expectedOutcome: DeliveryExecutionOutcome.Failed, timeOffset: TimeSpan.FromSeconds(10)),
                    ShopifyRequest("{\"id\":4001}", "orders/create", "sh-flaky-1", ShopifySecret, throwInHandler: true, expectedStatus: 500, expectedOutcome: DeliveryExecutionOutcome.Failed, timeOffset: TimeSpan.FromMinutes(1)),
                    ShopifyRequest("{\"id\":4001}", "orders/create", "sh-flaky-1", ShopifySecret, throwInHandler: false, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded, timeOffset: TimeSpan.FromMinutes(3)),
                    ShopifyRequest("{\"id\":4001}", "orders/create", "sh-flaky-1", ShopifySecret, throwInHandler: false, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Duplicate, timeOffset: TimeSpan.FromMinutes(4)),
                },
                expectedProcessedCount: 4,
                expectedDeliveryCount: 2,
                expectedFinalStatuses: new[] { DeliveryStatus.Succeeded, DeliveryStatus.Duplicate }));

            cases.Add(new MatrixCase(
                "SH-07-ConcurrentThreeWideBurstExecutesOnce",
                "ShopifyOrderSyncHandler",
                shopifyAuth,
                shopifyDedup,
                new[] { ShopifyRequest("{\"id\":4002}", "orders/create", "sh-burst-3", ShopifySecret, burstWidth: 3) }));

            cases.Add(new MatrixCase(
                "SH-08-InvalidBase64HmacRejected",
                "ShopifyOrderSyncHandler",
                shopifyAuth,
                shopifyDedup,
                new[] { RawRequest("{\"id\":5001}", Headers(("X-Shopify-Hmac-Sha256", "not-valid-base64!!!"), ("X-Shopify-Webhook-Id", "sh-badb64")), expectedStatus: 401) },
                expectedProcessedCount: 0,
                expectedDeliveryCount: 0));

            cases.Add(new MatrixCase(
                "SH-09-TamperedBodyFailsHmac",
                "ShopifyOrderSyncHandler",
                shopifyAuth,
                shopifyDedup,
                new[] { ShopifyRequest("{\"id\":5002,\"total_price\":\"0.01\"}", "orders/paid", "sh-tamper", ShopifySecret, signDifferentBody: "{\"id\":5002,\"total_price\":\"999.00\"}", expectedStatus: 401) },
                expectedProcessedCount: 0,
                expectedDeliveryCount: 0));

            cases.Add(new MatrixCase(
                "SH-10-UnicodeAndEmojiAddressSignsRawUtf8",
                "ShopifyOrderSyncHandler",
                shopifyAuth,
                shopifyDedup,
                new[] { ShopifyRequest("{\"id\":5003,\"customer\":{\"name\":\"Søren Åkerman 🚚\",\"city\":\"Zürich\",\"note\":\"£250 café\"}}", "orders/create", "sh-utf8", ShopifySecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded) },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 1));

            byte[] bomPayload = new byte[] { 0xEF, 0xBB, 0xBF }.Concat(Encoding.UTF8.GetBytes("{\"id\":5004,\"bom\":true}")).ToArray();
            cases.Add(new MatrixCase(
                "SH-11-Utf8BomBytesSignAndDeduplicateVerbatim",
                "ShopifyOrderSyncHandler",
                shopifyAuth,
                shopifyDedup,
                new[]
                {
                    ShopifyBytesRequest(bomPayload, "orders/create", "sh-bom-1", ShopifySecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                    ShopifyBytesRequest(bomPayload, "orders/create", "sh-bom-1", ShopifySecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Duplicate),
                },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 2));

            cases.Add(new MatrixCase(
                "SH-12-RotatingSecretAccepted",
                "ShopifyOrderSyncHandler",
                shopifyAuth,
                shopifyDedup,
                new[] { ShopifyRequest("{\"id\":5005}", "orders/paid", "sh-rot-1", ShopifyOldSecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded) },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 1));

            cases.Add(new MatrixCase(
                "SH-13-ManualReplayBlocksLateShopifyRetry",
                "ShopifyOrderSyncHandler",
                shopifyAuth,
                shopifyDedup,
                new[]
                {
                    ShopifyRequest("{\"id\":5006}", "orders/create", "sh-manual-1", ShopifySecret, throwInHandler: true, expectedStatus: 202, expectedOutcome: DeliveryExecutionOutcome.Failed),
                    ManualReplayStep(0, TimeSpan.FromMinutes(10)),
                    ShopifyRequest("{\"id\":5006}", "orders/create", "sh-manual-1", ShopifySecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Duplicate, timeOffset: TimeSpan.FromMinutes(30)),
                },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 2,
                expectedFinalStatuses: new[] { DeliveryStatus.Succeeded, DeliveryStatus.Duplicate }));
        }

        private static void AddStripeCases(List<MatrixCase> cases)
        {
            IWebhookAuthenticator stripeAuth = new HmacAuthenticator(WebhookAuthPresets.Stripe(
                new StaticSecretProvider(WebhookSecret.FromUtf8(StripeSecret)
                    .WithRotatingUtf8(StripeOldSecret, Now.AddDays(5)))));
            DeduplicationOptions stripeDedup = new(null, TimeSpan.FromHours(72), TimeSpan.FromMinutes(15));
            Func<WebhookAuthContext, string?> extractStripeEventId = ctx =>
            {
                using JsonDocument doc = JsonDocument.Parse(ctx.Body);
                return doc.RootElement.TryGetProperty("id", out JsonElement idProp) ? idProp.GetString() : null;
            };

            string[] types =
            {
                "payment_intent.succeeded",
                "payment_intent.payment_failed",
                "invoice.paid",
                "invoice.payment_failed",
                "charge.refunded",
                "charge.dispute.created",
                "customer.subscription.created",
                "customer.subscription.deleted",
                "checkout.session.completed",
                "payout.paid",
            };

            foreach (string type in types)
            {
                string evtId = "evt_" + type.Replace('.', '_');
                string body = $"{{\"id\":\"{evtId}\",\"type\":\"{type}\",\"pending_webhooks\":2,\"data\":{{\"object\":{{\"id\":\"obj_1\"}}}}}}";
                int status = type == "charge.refunded" ? 202 : 200;
                cases.Add(new MatrixCase(
                    $"ST-01-{type.Replace('.', '-')}",
                    "StripePaymentEventHandler",
                    stripeAuth,
                    stripeDedup,
                    new[] { StripeRequest(body, Now.ToUnixTimeSeconds(), StripeSecret, expectedStatus: status, handlerStatus: status, expectedOutcome: DeliveryExecutionOutcome.Succeeded, expectedSource: DeduplicationKeySource.Handler) },
                    extractHandlerKey: extractStripeEventId,
                    expectedProcessedCount: 1,
                    expectedDeliveryCount: 1));
            }

            cases.Add(new MatrixCase(
                "ST-02-RetryWithFreshTimestampAndMutatedPendingWebhooksDeduplicatesByEventId",
                "StripePaymentEventHandler",
                stripeAuth,
                stripeDedup,
                new[]
                {
                    StripeRequest("{\"id\":\"evt_retry_1\",\"type\":\"invoice.paid\",\"pending_webhooks\":3}", Now.ToUnixTimeSeconds(), StripeSecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded, expectedSource: DeduplicationKeySource.Handler),
                    StripeRequest("{\"id\":\"evt_retry_1\",\"type\":\"invoice.paid\",\"pending_webhooks\":2}", Now.AddMinutes(4).ToUnixTimeSeconds(), StripeSecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Duplicate, expectedSource: DeduplicationKeySource.Handler, timeOffset: TimeSpan.FromMinutes(4)),
                },
                extractHandlerKey: extractStripeEventId,
                expectedProcessedCount: 1,
                expectedDeliveryCount: 2));

            cases.Add(new MatrixCase(
                "ST-03-TwoDistinctEventsSharingCreatedTimestampBothProcess",
                "StripePaymentEventHandler",
                stripeAuth,
                stripeDedup,
                new[]
                {
                    StripeRequest("{\"id\":\"evt_same_ts_a\",\"created\":1765267200,\"type\":\"invoice.paid\"}", Now.ToUnixTimeSeconds(), StripeSecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                    StripeRequest("{\"id\":\"evt_same_ts_b\",\"created\":1765267200,\"type\":\"invoice.paid\"}", Now.ToUnixTimeSeconds(), StripeSecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                },
                extractHandlerKey: extractStripeEventId,
                expectedProcessedCount: 2,
                expectedDeliveryCount: 2));

            cases.Add(new MatrixCase(
                "ST-04-StaleTimestampPast5MinWindowRejected",
                "StripePaymentEventHandler",
                stripeAuth,
                stripeDedup,
                new[] { StripeRequest("{\"id\":\"evt_old\",\"type\":\"invoice.paid\"}", Now.AddMinutes(-6).ToUnixTimeSeconds(), StripeSecret, expectedStatus: 401) },
                extractHandlerKey: extractStripeEventId,
                expectedProcessedCount: 0,
                expectedDeliveryCount: 0));

            cases.Add(new MatrixCase(
                "ST-05-FutureSkewedTimestampPast5MinWindowRejected",
                "StripePaymentEventHandler",
                stripeAuth,
                stripeDedup,
                new[] { StripeRequest("{\"id\":\"evt_future\",\"type\":\"invoice.paid\"}", Now.AddMinutes(6).ToUnixTimeSeconds(), StripeSecret, expectedStatus: 401) },
                extractHandlerKey: extractStripeEventId,
                expectedProcessedCount: 0,
                expectedDeliveryCount: 0));

            cases.Add(new MatrixCase(
                "ST-06-MultipleV1SignaturesRotationAccepted",
                "StripePaymentEventHandler",
                stripeAuth,
                stripeDedup,
                new[] { StripeRequest("{\"id\":\"evt_dual_v1\",\"type\":\"invoice.paid\"}", Now.ToUnixTimeSeconds(), StripeOldSecret, extraDecoyV1: true, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded) },
                extractHandlerKey: extractStripeEventId,
                expectedProcessedCount: 1,
                expectedDeliveryCount: 1));

            cases.Add(new MatrixCase(
                "ST-07-HandlerReturning400ReleasesClaimForCorrectedRetry",
                "StripePaymentEventHandler",
                stripeAuth,
                stripeDedup,
                new[]
                {
                    StripeRequest("{\"id\":\"evt_bad_400\"}", Now.ToUnixTimeSeconds(), StripeSecret, handlerStatus: 400, expectedStatus: 400, expectedOutcome: DeliveryExecutionOutcome.HandlerReturnedError),
                    StripeRequest("{\"id\":\"evt_bad_400\",\"type\":\"invoice.paid\"}", Now.AddSeconds(10).ToUnixTimeSeconds(), StripeSecret, handlerStatus: 200, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded, timeOffset: TimeSpan.FromSeconds(10)),
                },
                extractHandlerKey: extractStripeEventId,
                expectedProcessedCount: 2,
                expectedDeliveryCount: 1));

            cases.Add(new MatrixCase(
                "ST-08-MalformedJsonInKeyExtractorCapturesUnkeyedFailure",
                "StripePaymentEventHandler",
                stripeAuth,
                stripeDedup,
                new[] { StripeRequest("{not-valid-json", Now.ToUnixTimeSeconds(), StripeSecret, expectedStatus: 202, expectedOutcome: DeliveryExecutionOutcome.Failed) },
                extractHandlerKey: extractStripeEventId,
                expectedProcessedCount: 0,
                expectedDeliveryCount: 1,
                expectedFinalStatuses: new[] { DeliveryStatus.Pending }));

            cases.Add(new MatrixCase(
                "ST-09-LateBackoffRetryAfterManualReplayBlocked",
                "StripePaymentEventHandler",
                stripeAuth,
                stripeDedup,
                new[]
                {
                    StripeRequest("{\"id\":\"evt_manual_replay\",\"type\":\"invoice.paid\"}", Now.ToUnixTimeSeconds(), StripeSecret, throwInHandler: true, expectedStatus: 202, expectedOutcome: DeliveryExecutionOutcome.Failed),
                    ManualReplayStep(0, TimeSpan.FromMinutes(5)),
                    StripeRequest("{\"id\":\"evt_manual_replay\",\"type\":\"invoice.paid\"}", Now.AddHours(2).ToUnixTimeSeconds(), StripeSecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Duplicate, timeOffset: TimeSpan.FromHours(2)),
                },
                extractHandlerKey: extractStripeEventId,
                expectedProcessedCount: 1,
                expectedDeliveryCount: 2));

            cases.Add(new MatrixCase(
                "ST-10-MissingStripeSignatureHeaderReturns401",
                "StripePaymentEventHandler",
                stripeAuth,
                stripeDedup,
                new[] { RawRequest("{\"id\":\"evt_nosig\",\"type\":\"invoice.paid\"}", Headers(), expectedStatus: 401) },
                extractHandlerKey: extractStripeEventId,
                expectedProcessedCount: 0,
                expectedDeliveryCount: 0));

            cases.Add(new MatrixCase(
                "ST-11-CaseSensitiveEventIdsAreDistinct",
                "StripePaymentEventHandler",
                stripeAuth,
                stripeDedup,
                new[]
                {
                    StripeRequest("{\"id\":\"evt_CaseA\",\"type\":\"invoice.paid\"}", Now.ToUnixTimeSeconds(), StripeSecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                    StripeRequest("{\"id\":\"evt_casea\",\"type\":\"invoice.paid\"}", Now.ToUnixTimeSeconds(), StripeSecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                },
                extractHandlerKey: extractStripeEventId,
                expectedProcessedCount: 2,
                expectedDeliveryCount: 2));
        }

        private static void AddSvixCases(List<MatrixCase> cases)
        {
            WebhookSecret svixSecret = WebhookSecret.Parse(SvixSecretText, SecretEncoding.StandardWebhooks)
                .WithRotating(SvixOldSecretText, SecretEncoding.StandardWebhooks, Now.AddDays(5));

            IWebhookAuthenticator svixAuth = new HmacAuthenticator(new HmacAuthOptions(new StaticSecretProvider(svixSecret), "webhook-signature")
            {
                Algorithm = HmacAlgorithm.Sha256,
                Encoding = SignatureEncoding.Base64,
                Extraction = SignatureExtraction.KeyValueElement("v1", pairSeparator: ' ', keyValueSeparator: ','),
                Template = SignedPayloadTemplate.Parse("{header:webhook-id}.{timestamp}.{body}"),
                Timestamp = TimestampValidation.FromHeader("webhook-timestamp", TimeSpan.FromMinutes(5)),
            });

            DeduplicationOptions svixDedup = new("webhook-id", TimeSpan.FromHours(28), TimeSpan.FromMinutes(15));

            string[] types =
            {
                "order.created",
                "shipment.dispatched",
                "inventory.adjusted",
                "invoice.voided",
                "customer.updated",
                "payment.settled",
            };

            foreach (string type in types)
            {
                string body = $"{{\"type\":\"{type}\",\"timestamp\":\"2026-12-09T08:00:00Z\",\"data\":{{\"ref\":\"{type}-01\"}}}}";
                cases.Add(new MatrixCase(
                    $"SV-01-{type.Replace('.', '-')}",
                    "SvixStandardWebhookHandler",
                    svixAuth,
                    svixDedup,
                    new[] { SvixRequest(body, $"msg_{type}", Now.ToUnixTimeSeconds(), SvixSecretText, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded, expectedSource: DeduplicationKeySource.IdHeader) },
                    expectedProcessedCount: 1,
                    expectedDeliveryCount: 1));
            }

            cases.Add(new MatrixCase(
                "SV-02-RetryWithNewTimestampAndNewSignatureBlockedByWebhookId",
                "SvixStandardWebhookHandler",
                svixAuth,
                svixDedup,
                new[]
                {
                    SvixRequest("{\"type\":\"order.created\"}", "msg_retry_1", Now.ToUnixTimeSeconds(), SvixSecretText, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                    SvixRequest("{\"type\":\"order.created\"}", "msg_retry_1", Now.AddMinutes(5).ToUnixTimeSeconds(), SvixSecretText, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Duplicate, timeOffset: TimeSpan.FromMinutes(5)),
                },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 2));

            cases.Add(new MatrixCase(
                "SV-03-DualSpaceDelimitedV1SignaturesRotationAccepted",
                "SvixStandardWebhookHandler",
                svixAuth,
                svixDedup,
                new[] { SvixRequest("{\"type\":\"order.created\"}", "msg_rot_1", Now.ToUnixTimeSeconds(), SvixOldSecretText, prependDecoyV1: true, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded) },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 1));

            cases.Add(new MatrixCase(
                "SV-04-UnknownV2SignatureVersionIgnoredWhenV1Matches",
                "SvixStandardWebhookHandler",
                svixAuth,
                svixDedup,
                new[] { SvixRequest("{\"type\":\"order.created\"}", "msg_v2_mix", Now.ToUnixTimeSeconds(), SvixSecretText, appendUnknownV2: true, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded) },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 1));

            cases.Add(new MatrixCase(
                "SV-05-TamperedWebhookIdFailsSignedHeaderTemplate",
                "SvixStandardWebhookHandler",
                svixAuth,
                svixDedup,
                new[] { SvixRequest("{\"type\":\"order.created\"}", "msg_real", Now.ToUnixTimeSeconds(), SvixSecretText, overrideHeaderIdAfterSigning: "msg_forged", expectedStatus: 401) },
                expectedProcessedCount: 0,
                expectedDeliveryCount: 0));

            cases.Add(new MatrixCase(
                "SV-06-ExpiredTimestampRejectedBeforeDedup",
                "SvixStandardWebhookHandler",
                svixAuth,
                svixDedup,
                new[] { SvixRequest("{\"type\":\"order.created\"}", "msg_expired_ts", Now.AddMinutes(-10).ToUnixTimeSeconds(), SvixSecretText, expectedStatus: 401) },
                expectedProcessedCount: 0,
                expectedDeliveryCount: 0));

            cases.Add(new MatrixCase(
                "SV-07-MissingWebhookTimestampRejected",
                "SvixStandardWebhookHandler",
                svixAuth,
                svixDedup,
                new[] { RawRequest("{\"type\":\"order.created\"}", Headers(("webhook-id", "msg_nots"), ("webhook-signature", "v1,AAAA")), expectedStatus: 401) },
                expectedProcessedCount: 0,
                expectedDeliveryCount: 0));

            cases.Add(new MatrixCase(
                "SV-08-DiscardedPendingMessageNotResurrectedBySvixBackoff",
                "SvixStandardWebhookHandler",
                svixAuth,
                svixDedup,
                new[]
                {
                    SvixRequest("{\"type\":\"order.created\"}", "msg_discard_1", Now.ToUnixTimeSeconds(), SvixSecretText, throwInHandler: true, expectedStatus: 202, expectedOutcome: DeliveryExecutionOutcome.Failed),
                    DiscardStep(0, TimeSpan.FromMinutes(1)),
                    SvixRequest("{\"type\":\"order.created\"}", "msg_discard_1", Now.AddMinutes(30).ToUnixTimeSeconds(), SvixSecretText, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Duplicate, timeOffset: TimeSpan.FromMinutes(30)),
                },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 2,
                expectedFinalStatuses: new[] { DeliveryStatus.Discarded, DeliveryStatus.Duplicate }));

            cases.Add(new MatrixCase(
                "SV-09-WindowExpiryPast28HoursAllowsRedelivery",
                "SvixStandardWebhookHandler",
                svixAuth,
                svixDedup,
                new[]
                {
                    SvixRequest("{\"type\":\"order.created\"}", "msg_28h", Now.ToUnixTimeSeconds(), SvixSecretText, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                    SvixRequest("{\"type\":\"order.created\"}", "msg_28h", Now.AddHours(29).ToUnixTimeSeconds(), SvixSecretText, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded, timeOffset: TimeSpan.FromHours(29)),
                },
                expectedProcessedCount: 2,
                expectedDeliveryCount: 2));

            cases.Add(new MatrixCase(
                "SV-10-SvixIdAliasHeaderConfigurationWorks",
                "SvixStandardWebhookHandler",
                new HmacAuthenticator(new HmacAuthOptions(new StaticSecretProvider(svixSecret), "svix-signature")
                {
                    Algorithm = HmacAlgorithm.Sha256,
                    Encoding = SignatureEncoding.Base64,
                    Extraction = SignatureExtraction.KeyValueElement("v1", pairSeparator: ' ', keyValueSeparator: ','),
                    Template = SignedPayloadTemplate.Parse("{header:svix-id}.{timestamp}.{body}"),
                    Timestamp = TimestampValidation.FromHeader("svix-timestamp", TimeSpan.FromMinutes(5)),
                }),
                new DeduplicationOptions("svix-id", TimeSpan.FromHours(24), TimeSpan.FromMinutes(15)),
                new[]
                {
                    SvixRequest("{\"type\":\"order.created\"}", "msg_alias_1", Now.ToUnixTimeSeconds(), SvixSecretText, headerPrefix: "svix", expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                    SvixRequest("{\"type\":\"order.created\"}", "msg_alias_1", Now.AddSeconds(30).ToUnixTimeSeconds(), SvixSecretText, headerPrefix: "svix", expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Duplicate, timeOffset: TimeSpan.FromSeconds(30)),
                },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 2));

            cases.Add(new MatrixCase(
                "SV-11-ConcurrentBurstOnSameWebhookIdRunsOnce",
                "SvixStandardWebhookHandler",
                svixAuth,
                svixDedup,
                new[] { SvixRequest("{\"type\":\"order.created\"}", "msg_burst", Now.ToUnixTimeSeconds(), SvixSecretText, burstWidth: 5) }));

            cases.Add(new MatrixCase(
                "SV-12-FailedThenRecoveredSvixRetryClearsPending",
                "SvixStandardWebhookHandler",
                svixAuth,
                svixDedup,
                new[]
                {
                    SvixRequest("{\"type\":\"payment.settled\"}", "msg_recover", Now.ToUnixTimeSeconds(), SvixSecretText, throwInHandler: true, expectedStatus: 202, expectedOutcome: DeliveryExecutionOutcome.Failed),
                    SvixRequest("{\"type\":\"payment.settled\"}", "msg_recover", Now.AddSeconds(5).ToUnixTimeSeconds(), SvixSecretText, throwInHandler: false, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded, timeOffset: TimeSpan.FromSeconds(5)),
                },
                expectedProcessedCount: 2,
                expectedDeliveryCount: 1,
                expectedFinalStatuses: new[] { DeliveryStatus.Succeeded }));

            cases.Add(new MatrixCase(
                "SV-13-WrongSecretRejected401",
                "SvixStandardWebhookHandler",
                svixAuth,
                svixDedup,
                new[] { SvixRequest("{\"type\":\"order.created\"}", "msg_wrong", Now.ToUnixTimeSeconds(), "whsec_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", expectedStatus: 401) },
                expectedProcessedCount: 0,
                expectedDeliveryCount: 0));
        }

        private static void AddWooCommerceCases(List<MatrixCase> cases)
        {
            IWebhookAuthenticator wooAuth = new HmacAuthenticator(new HmacAuthOptions(
                new StaticSecretProvider(WebhookSecret.FromUtf8(WooSecret)),
                "X-WC-Webhook-Signature")
            {
                Algorithm = HmacAlgorithm.Sha256,
                Encoding = SignatureEncoding.Base64,
            });
            DeduplicationOptions wooDedup = new(null, TimeSpan.FromHours(72), TimeSpan.FromMinutes(15));
            Func<WebhookAuthContext, string?> extractWooKey = ctx =>
            {
                string text = Encoding.UTF8.GetString(ctx.Body).Trim();
                if (!text.StartsWith('{'))
                {
                    return null;
                }

                using JsonDocument doc = JsonDocument.Parse(text);
                string? id = doc.RootElement.TryGetProperty("id", out JsonElement idProp) ? idProp.ToString() : null;
                string? mod = doc.RootElement.TryGetProperty("date_modified_gmt", out JsonElement modProp) ? modProp.GetString() : "0";
                string res = ctx.TryGetHeaderValues("X-WC-Webhook-Resource", out IReadOnlyList<string> vals) ? vals[0] : "resource";
                return string.IsNullOrWhiteSpace(id) ? null : $"{res}:{id}:{mod}";
            };

            string[] resources =
            {
                "product.created",
                "product.updated",
                "order.created",
                "order.updated",
                "customer.created",
                "coupon.updated",
            };

            foreach (string topic in resources)
            {
                string resource = topic.Split('.')[0];
                string body = $"{{\"id\":900,\"date_modified_gmt\":\"2026-12-09T08:00:00\",\"topic\":\"{topic}\"}}";
                cases.Add(new MatrixCase(
                    $"WC-01-{topic.Replace('.', '-')}",
                    "WooCommerceCatalogSyncHandler",
                    wooAuth,
                    wooDedup,
                    new[] { WooRequest(body, topic, resource, Guid.NewGuid().ToString(), WooSecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded, expectedSource: DeduplicationKeySource.Handler) },
                    extractHandlerKey: extractWooKey,
                    expectedProcessedCount: 1,
                    expectedDeliveryCount: 1));
            }

            cases.Add(new MatrixCase(
                "WC-02-FormUrlEncodedPingFallsBackToBodyHash",
                "WooCommerceCatalogSyncHandler",
                wooAuth,
                wooDedup,
                new[]
                {
                    WooRequest("webhook_id=42", "ping", "webhook", "rand-1", WooSecret, contentType: "application/x-www-form-urlencoded", expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded, expectedSource: DeduplicationKeySource.BodyHash),
                    WooRequest("webhook_id=42", "ping", "webhook", "rand-2", WooSecret, contentType: "application/x-www-form-urlencoded", expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.SuspectedDuplicate, expectedSource: DeduplicationKeySource.BodyHash),
                },
                extractHandlerKey: extractWooKey,
                expectedProcessedCount: 1,
                expectedDeliveryCount: 2));

            cases.Add(new MatrixCase(
                "WC-03-RandomDeliveryIdSameModifiedTimestampDeduplicatesViaCompositeKey",
                "WooCommerceCatalogSyncHandler",
                wooAuth,
                wooDedup,
                new[]
                {
                    WooRequest("{\"id\":77,\"name\":\"Bolt\",\"date_modified_gmt\":\"2026-12-09T08:00:00\"}", "product.updated", "product", "wc-rand-1", WooSecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                    WooRequest("{\"date_modified_gmt\":\"2026-12-09T08:00:00\",\"id\":77,\"name\":\"Bolt\"}", "product.updated", "product", "wc-rand-2", WooSecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Duplicate),
                },
                extractHandlerKey: extractWooKey,
                expectedProcessedCount: 1,
                expectedDeliveryCount: 2));

            cases.Add(new MatrixCase(
                "WC-04-AdvancedDateModifiedProcessesAsNewUpdate",
                "WooCommerceCatalogSyncHandler",
                wooAuth,
                wooDedup,
                new[]
                {
                    WooRequest("{\"id\":78,\"date_modified_gmt\":\"2026-12-09T08:00:00\"}", "product.updated", "product", "wc-rand-3", WooSecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                    WooRequest("{\"id\":78,\"date_modified_gmt\":\"2026-12-09T08:01:00\"}", "product.updated", "product", "wc-rand-4", WooSecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                },
                extractHandlerKey: extractWooKey,
                expectedProcessedCount: 2,
                expectedDeliveryCount: 2));

            cases.Add(new MatrixCase(
                "WC-05-SameIdDifferentResourceTypesDoNotCollide",
                "WooCommerceCatalogSyncHandler",
                wooAuth,
                wooDedup,
                new[]
                {
                    WooRequest("{\"id\":10,\"date_modified_gmt\":\"2026-12-09T08:00:00\"}", "product.updated", "product", "wc-r1", WooSecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                    WooRequest("{\"id\":10,\"date_modified_gmt\":\"2026-12-09T08:00:00\"}", "order.updated", "order", "wc-r2", WooSecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                },
                extractHandlerKey: extractWooKey,
                expectedProcessedCount: 2,
                expectedDeliveryCount: 2));

            cases.Add(new MatrixCase(
                "WC-06-InvalidBase64SignatureRejected401",
                "WooCommerceCatalogSyncHandler",
                wooAuth,
                wooDedup,
                new[] { RawRequest("{\"id\":11}", Headers(("X-WC-Webhook-Signature", "%%%")), expectedStatus: 401) },
                extractHandlerKey: extractWooKey,
                expectedProcessedCount: 0,
                expectedDeliveryCount: 0));

            cases.Add(new MatrixCase(
                "WC-07-MissingSignatureHeaderRejected401",
                "WooCommerceCatalogSyncHandler",
                wooAuth,
                wooDedup,
                new[] { RawRequest("{\"id\":12}", Headers(("X-WC-Webhook-Delivery-ID", "wc-nosig")), expectedStatus: 401) },
                extractHandlerKey: extractWooKey,
                expectedProcessedCount: 0,
                expectedDeliveryCount: 0));

            cases.Add(new MatrixCase(
                "WC-08-NullSecretProviderFailsClosed401",
                "WooCommerceCatalogSyncHandler",
                new HmacAuthenticator(new HmacAuthOptions(new NullSecretProvider(), "X-WC-Webhook-Signature") { Encoding = SignatureEncoding.Base64 }),
                wooDedup,
                new[] { WooRequest("{\"id\":13}", "order.created", "order", "wc-null", WooSecret, expectedStatus: 401) },
                extractHandlerKey: extractWooKey,
                expectedProcessedCount: 0,
                expectedDeliveryCount: 0));

            cases.Add(new MatrixCase(
                "WC-09-WrongSecretRejected401",
                "WooCommerceCatalogSyncHandler",
                wooAuth,
                wooDedup,
                new[] { WooRequest("{\"id\":14}", "order.created", "order", "wc-wrong", "not-the-secret", expectedStatus: 401) },
                extractHandlerKey: extractWooKey,
                expectedProcessedCount: 0,
                expectedDeliveryCount: 0));
        }

        private static void AddJwtAndAllowlistCases(List<MatrixCase> cases)
        {
            byte[] jwtKey = Encoding.UTF8.GetBytes(JwtSecretText);
            IWebhookAuthenticator jwtHs256 = new JwtAuthenticator(WebhookAuthPresets.JwtBearer(
                new StaticSecretProvider(WebhookSecret.FromUtf8(JwtSecretText))));
            IWebhookAuthenticator jwtHs512 = new JwtAuthenticator(new JwtAuthOptions(
                new StaticSecretProvider(WebhookSecret.FromUtf8(JwtSecretText)))
            {
                Algorithm = HmacAlgorithm.Sha512,
            });
            IWebhookAuthenticator jwtWithAllowlist = new IpAllowlistAuthenticator(
                jwtHs256,
                IpAllowlist.Parse("203.0.113.0/24", "2001:db8::/32"),
                clientAddressHeader: "X-Forwarded-For",
                trustedProxyDepth: 1);
            IWebhookAuthenticator jwtWithRealIp = new IpAllowlistAuthenticator(
                jwtHs256,
                IpAllowlist.Parse("198.51.100.10/32"),
                clientAddressHeader: "X-Real-IP",
                trustedProxyDepth: 1);

            DeduplicationOptions partnerDedup = new("X-Partner-Delivery-Id", TimeSpan.FromHours(72), TimeSpan.FromMinutes(15));

            cases.Add(new MatrixCase(
                "JWT-01-ValidHs256Shipment201",
                "JwtPartnerFulfillmentHandler",
                jwtHs256,
                partnerDedup,
                new[] { JwtRequest("{\"shipmentNbr\":\"SH001\",\"trackingNumber\":\"1Z999\"}", jwtKey, HmacAlgorithm.Sha256, WebhookId.ToString(), Now.AddMinutes(5).ToUnixTimeSeconds(), deliveryId: "3pl-001", handlerStatus: 201, expectedStatus: 201, expectedOutcome: DeliveryExecutionOutcome.Succeeded) },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 1));

            cases.Add(new MatrixCase(
                "JWT-02-ValidHs512Shipment201",
                "JwtPartnerFulfillmentHandler",
                jwtHs512,
                partnerDedup,
                new[] { JwtRequest("{\"shipmentNbr\":\"SH002\",\"trackingNumber\":\"1Z888\"}", jwtKey, HmacAlgorithm.Sha512, WebhookId.ToString(), Now.AddMinutes(5).ToUnixTimeSeconds(), deliveryId: "3pl-002", handlerStatus: 201, expectedStatus: 201, expectedOutcome: DeliveryExecutionOutcome.Succeeded) },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 1));

            cases.Add(new MatrixCase(
                "JWT-03-DuplicatePartnerIdBlockedEvenWithFreshJwt",
                "JwtPartnerFulfillmentHandler",
                jwtHs256,
                partnerDedup,
                new[]
                {
                    JwtRequest("{\"shipmentNbr\":\"SH003\",\"trackingNumber\":\"1Z777\"}", jwtKey, HmacAlgorithm.Sha256, WebhookId.ToString(), Now.AddMinutes(5).ToUnixTimeSeconds(), deliveryId: "3pl-003", handlerStatus: 201, expectedStatus: 201, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                    JwtRequest("{\"shipmentNbr\":\"SH003\",\"trackingNumber\":\"1Z777\"}", jwtKey, HmacAlgorithm.Sha256, WebhookId.ToString(), Now.AddMinutes(10).ToUnixTimeSeconds(), deliveryId: "3pl-003", expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Duplicate, timeOffset: TimeSpan.FromMinutes(2)),
                },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 2));

            cases.Add(new MatrixCase(
                "JWT-04-MissingPartnerIdHeaderFallsBackToBodyHashHeaderMissing",
                "JwtPartnerFulfillmentHandler",
                jwtHs256,
                partnerDedup,
                new[]
                {
                    JwtRequest("{\"shipmentNbr\":\"SH004\",\"trackingNumber\":\"1Z666\"}", jwtKey, HmacAlgorithm.Sha256, WebhookId.ToString(), Now.AddMinutes(5).ToUnixTimeSeconds(), deliveryId: null, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded, expectedSource: DeduplicationKeySource.BodyHashHeaderMissing),
                    JwtRequest("{\"shipmentNbr\":\"SH004\",\"trackingNumber\":\"1Z666\"}", jwtKey, HmacAlgorithm.Sha256, WebhookId.ToString(), Now.AddMinutes(6).ToUnixTimeSeconds(), deliveryId: null, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.SuspectedDuplicate, expectedSource: DeduplicationKeySource.BodyHashHeaderMissing),
                },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 2));

            cases.Add(new MatrixCase(
                "JWT-05-ModifiedBodyFailsBhClaim401",
                "JwtPartnerFulfillmentHandler",
                jwtHs256,
                partnerDedup,
                new[] { JwtRequest("{\"shipmentNbr\":\"SH005\",\"trackingNumber\":\"TAMPERED\"}", jwtKey, HmacAlgorithm.Sha256, WebhookId.ToString(), Now.AddMinutes(5).ToUnixTimeSeconds(), deliveryId: "3pl-bh", signDifferentBody: "{\"shipmentNbr\":\"SH005\",\"trackingNumber\":\"ORIGINAL\"}", expectedStatus: 401) },
                expectedProcessedCount: 0,
                expectedDeliveryCount: 0));

            cases.Add(new MatrixCase(
                "JWT-06-WrongAudienceWebhookIdRejected401",
                "JwtPartnerFulfillmentHandler",
                jwtHs256,
                partnerDedup,
                new[] { JwtRequest("{\"shipmentNbr\":\"SH006\"}", jwtKey, HmacAlgorithm.Sha256, Guid.NewGuid().ToString(), Now.AddMinutes(5).ToUnixTimeSeconds(), deliveryId: "3pl-aud", expectedStatus: 401) },
                expectedProcessedCount: 0,
                expectedDeliveryCount: 0));

            cases.Add(new MatrixCase(
                "JWT-07-ExpiredTokenRejected401",
                "JwtPartnerFulfillmentHandler",
                jwtHs256,
                partnerDedup,
                new[] { JwtRequest("{\"shipmentNbr\":\"SH007\"}", jwtKey, HmacAlgorithm.Sha256, WebhookId.ToString(), Now.AddMinutes(-5).ToUnixTimeSeconds(), deliveryId: "3pl-exp", expectedStatus: 401) },
                expectedProcessedCount: 0,
                expectedDeliveryCount: 0));

            cases.Add(new MatrixCase(
                "JWT-08-FutureNbfTokenRejected401",
                "JwtPartnerFulfillmentHandler",
                jwtHs256,
                partnerDedup,
                new[] { JwtRequest("{\"shipmentNbr\":\"SH008\"}", jwtKey, HmacAlgorithm.Sha256, WebhookId.ToString(), Now.AddMinutes(20).ToUnixTimeSeconds(), nbf: Now.AddMinutes(10).ToUnixTimeSeconds(), deliveryId: "3pl-nbf", expectedStatus: 401) },
                expectedProcessedCount: 0,
                expectedDeliveryCount: 0));

            cases.Add(new MatrixCase(
                "JWT-09-AlgNoneRejected401",
                "JwtPartnerFulfillmentHandler",
                jwtHs256,
                partnerDedup,
                new[] { RawRequest("{\"shipmentNbr\":\"SH009\"}", Headers(("Authorization", "Bearer " + JwtTestTokens.Base64Url("{\"alg\":\"none\",\"typ\":\"JWT\"}") + "." + JwtTestTokens.Base64Url("{\"aud\":\"" + WebhookId + "\"}") + ".")), expectedStatus: 401) },
                expectedProcessedCount: 0,
                expectedDeliveryCount: 0));

            cases.Add(new MatrixCase(
                "JWT-10-422ValidationErrorReleasesClaim",
                "JwtPartnerFulfillmentHandler",
                jwtHs256,
                partnerDedup,
                new[]
                {
                    JwtRequest("{\"shipmentNbr\":\"SH010\"}", jwtKey, HmacAlgorithm.Sha256, WebhookId.ToString(), Now.AddMinutes(5).ToUnixTimeSeconds(), deliveryId: "3pl-422", handlerStatus: 422, expectedStatus: 422, expectedOutcome: DeliveryExecutionOutcome.HandlerReturnedError),
                    JwtRequest("{\"shipmentNbr\":\"SH010\",\"trackingNumber\":\"1ZFIXED\"}", jwtKey, HmacAlgorithm.Sha256, WebhookId.ToString(), Now.AddMinutes(5).ToUnixTimeSeconds(), deliveryId: "3pl-422", handlerStatus: 201, expectedStatus: 201, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                },
                expectedProcessedCount: 2,
                expectedDeliveryCount: 1));

            cases.Add(new MatrixCase(
                "JWT-11-AllowlistedIpv4Passes",
                "JwtPartnerFulfillmentHandler",
                jwtWithAllowlist,
                partnerDedup,
                new[] { JwtRequest("{\"shipmentNbr\":\"SH011\"}", jwtKey, HmacAlgorithm.Sha256, WebhookId.ToString(), Now.AddMinutes(5).ToUnixTimeSeconds(), deliveryId: "3pl-ip4", extraHeader: ("X-Forwarded-For", "203.0.113.42"), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded) },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 1));

            cases.Add(new MatrixCase(
                "JWT-12-AllowlistedIpv6Passes",
                "JwtPartnerFulfillmentHandler",
                jwtWithAllowlist,
                partnerDedup,
                new[] { JwtRequest("{\"shipmentNbr\":\"SH012\"}", jwtKey, HmacAlgorithm.Sha256, WebhookId.ToString(), Now.AddMinutes(5).ToUnixTimeSeconds(), deliveryId: "3pl-ip6", extraHeader: ("X-Forwarded-For", "[2001:db8::42]:54321"), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded) },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 1));

            cases.Add(new MatrixCase(
                "JWT-13-SpoofedLeftXffIgnoredWhenRightmostMatches",
                "JwtPartnerFulfillmentHandler",
                jwtWithAllowlist,
                partnerDedup,
                new[] { JwtRequest("{\"shipmentNbr\":\"SH013\"}", jwtKey, HmacAlgorithm.Sha256, WebhookId.ToString(), Now.AddMinutes(5).ToUnixTimeSeconds(), deliveryId: "3pl-xff-ok", extraHeader: ("X-Forwarded-For", "198.51.100.99, 203.0.113.7"), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded) },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 1));

            cases.Add(new MatrixCase(
                "JWT-14-SpoofedLeftAllowlistedIpRejectedWhenRightmostDisallowed",
                "JwtPartnerFulfillmentHandler",
                jwtWithAllowlist,
                partnerDedup,
                new[] { JwtRequest("{\"shipmentNbr\":\"SH014\"}", jwtKey, HmacAlgorithm.Sha256, WebhookId.ToString(), Now.AddMinutes(5).ToUnixTimeSeconds(), deliveryId: "3pl-xff-bad", extraHeader: ("X-Forwarded-For", "203.0.113.7, 198.51.100.99"), expectedStatus: 401) },
                expectedProcessedCount: 0,
                expectedDeliveryCount: 0));

            cases.Add(new MatrixCase(
                "JWT-15-DisallowedIpRejectedWithoutPoisoningId",
                "JwtPartnerFulfillmentHandler",
                jwtWithAllowlist,
                partnerDedup,
                new[]
                {
                    JwtRequest("{\"shipmentNbr\":\"SH015\"}", jwtKey, HmacAlgorithm.Sha256, WebhookId.ToString(), Now.AddMinutes(5).ToUnixTimeSeconds(), deliveryId: "3pl-ip-poison", extraHeader: ("X-Forwarded-For", "192.0.2.1"), expectedStatus: 401),
                    JwtRequest("{\"shipmentNbr\":\"SH015\"}", jwtKey, HmacAlgorithm.Sha256, WebhookId.ToString(), Now.AddMinutes(5).ToUnixTimeSeconds(), deliveryId: "3pl-ip-poison", extraHeader: ("X-Forwarded-For", "203.0.113.5"), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 1));

            cases.Add(new MatrixCase(
                "JWT-16-MissingForwardedHeaderFailsClosed401",
                "JwtPartnerFulfillmentHandler",
                jwtWithAllowlist,
                partnerDedup,
                new[] { JwtRequest("{\"shipmentNbr\":\"SH016\"}", jwtKey, HmacAlgorithm.Sha256, WebhookId.ToString(), Now.AddMinutes(5).ToUnixTimeSeconds(), deliveryId: "3pl-noxff", expectedStatus: 401) },
                expectedProcessedCount: 0,
                expectedDeliveryCount: 0));

            cases.Add(new MatrixCase(
                "JWT-17-CustomRealIpHeaderPasses",
                "JwtPartnerFulfillmentHandler",
                jwtWithRealIp,
                partnerDedup,
                new[] { JwtRequest("{\"shipmentNbr\":\"SH017\"}", jwtKey, HmacAlgorithm.Sha256, WebhookId.ToString(), Now.AddMinutes(5).ToUnixTimeSeconds(), deliveryId: "3pl-realip", extraHeader: ("X-Real-IP", "198.51.100.10"), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded) },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 1));

            cases.Add(new MatrixCase(
                "JWT-18-Ipv4WithPortStrippedAndAccepted",
                "JwtPartnerFulfillmentHandler",
                jwtWithAllowlist,
                partnerDedup,
                new[] { JwtRequest("{\"shipmentNbr\":\"SH018\"}", jwtKey, HmacAlgorithm.Sha256, WebhookId.ToString(), Now.AddMinutes(5).ToUnixTimeSeconds(), deliveryId: "3pl-port", extraHeader: ("X-Forwarded-For", "203.0.113.88:44312"), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded) },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 1));
        }

        private static void AddBasicSharedAndEncodingCases(List<MatrixCase> cases)
        {
            IWebhookAuthenticator basicAuth = new BasicAuthenticator(
                new StaticSecretProvider(WebhookSecret.FromUtf8(BasicCredential)),
                realm: "legacy-erp");
            IWebhookAuthenticator sharedAuth = new SharedSecretAuthenticator(
                new StaticSecretProvider(WebhookSecret.FromUtf8(SharedToken)),
                secretHeader: "X-Webhook-Token");

            DeduplicationOptions basicDedup = new("X-Message-Id", TimeSpan.FromHours(48), TimeSpan.FromMinutes(15));
            DeduplicationOptions hashOnlyDedup = new(null, TimeSpan.FromHours(72), TimeSpan.FromMinutes(15));

            string validBasic = "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes(BasicCredential));
            string badBasic = "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes("erp_webhook:WrongPass"));

            cases.Add(new MatrixCase(
                "ENC-01-BasicValidWithMessageIdDedup",
                "LegacyBasicIntegrationHandler",
                basicAuth,
                basicDedup,
                new[]
                {
                    RawRequest("<Order><Number>SO100</Number></Order>", Headers(("Authorization", validBasic), ("X-Message-Id", "msg-xml-1")), contentType: "application/xml", expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                    RawRequest("<Order><Number>SO100</Number></Order>", Headers(("Authorization", validBasic), ("X-Message-Id", "msg-xml-1")), contentType: "application/xml", expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Duplicate),
                },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 2));

            cases.Add(new MatrixCase(
                "ENC-02-BasicWrongPasswordReturns401",
                "LegacyBasicIntegrationHandler",
                basicAuth,
                basicDedup,
                new[] { RawRequest("<Order/>", Headers(("Authorization", badBasic), ("X-Message-Id", "msg-badpw")), expectedStatus: 401) },
                expectedProcessedCount: 0,
                expectedDeliveryCount: 0));

            cases.Add(new MatrixCase(
                "ENC-03-BasicMissingAuthHeaderReturns401",
                "LegacyBasicIntegrationHandler",
                basicAuth,
                basicDedup,
                new[] { RawRequest("<Order/>", Headers(("X-Message-Id", "msg-noauth")), expectedStatus: 401) },
                expectedProcessedCount: 0,
                expectedDeliveryCount: 0));

            cases.Add(new MatrixCase(
                "ENC-04-SharedSecretValidWithSha256Fallback",
                "BodyHashFallbackAlertHandler",
                sharedAuth,
                hashOnlyDedup,
                new[]
                {
                    RawRequest("{\"sku\":\"ITEM-01\",\"delta\":-2}", Headers(("X-Webhook-Token", SharedToken)), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded, expectedSource: DeduplicationKeySource.BodyHash),
                    RawRequest("{\"sku\":\"ITEM-01\",\"delta\":-2}", Headers(("X-Webhook-Token", SharedToken)), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.SuspectedDuplicate, expectedSource: DeduplicationKeySource.BodyHash),
                },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 2));

            cases.Add(new MatrixCase(
                "ENC-05-SharedSecretWrongTokenReturns401",
                "BodyHashFallbackAlertHandler",
                sharedAuth,
                hashOnlyDedup,
                new[] { RawRequest("{\"sku\":\"ITEM-01\"}", Headers(("X-Webhook-Token", "wrong")), expectedStatus: 401) },
                expectedProcessedCount: 0,
                expectedDeliveryCount: 0));

            cases.Add(new MatrixCase(
                "ENC-06-XmlSoapEnvelope",
                "LegacyBasicIntegrationHandler",
                basicAuth,
                hashOnlyDedup,
                new[] { RawRequest("<?xml version=\"1.0\" encoding=\"utf-8\"?><soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\"><soap:Body><Sync/></soap:Body></soap:Envelope>", Headers(("Authorization", validBasic)), contentType: "text/xml; charset=utf-8", expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded) },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 1));

            cases.Add(new MatrixCase(
                "ENC-07-FormUrlEncodedBody",
                "LegacyBasicIntegrationHandler",
                basicAuth,
                hashOnlyDedup,
                new[] { RawRequest("order=SO-42&status=approved&note=hello%20world", Headers(("Authorization", validBasic)), contentType: "application/x-www-form-urlencoded", expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded) },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 1));

            cases.Add(new MatrixCase(
                "ENC-08-PlainTextBody",
                "LegacyBasicIntegrationHandler",
                basicAuth,
                hashOnlyDedup,
                new[] { RawRequest("SHIPMENT_DISPATCHED|SH000123|DHL", Headers(("Authorization", validBasic)), contentType: "text/plain", expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded) },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 1));

            byte[] latin1 = Encoding.GetEncoding("ISO-8859-1").GetBytes("Café £199.50 — naïve");
            cases.Add(new MatrixCase(
                "ENC-09-Iso88591AccentedBytesDeduplicateExactly",
                "LegacyBasicIntegrationHandler",
                basicAuth,
                hashOnlyDedup,
                new[]
                {
                    RawBytesRequest(latin1, Headers(("Authorization", validBasic)), contentType: "text/plain; charset=ISO-8859-1", expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                    RawBytesRequest(latin1, Headers(("Authorization", validBasic)), contentType: "text/plain; charset=ISO-8859-1", expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.SuspectedDuplicate),
                },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 2));

            byte[] rawBinary = { 0x1F, 0x8B, 0x08, 0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0xFF, 0xFE, 0x01 };
            cases.Add(new MatrixCase(
                "ENC-10-RawBinaryOctetStreamDeduplicatesByExactBytes",
                "LegacyBasicIntegrationHandler",
                basicAuth,
                hashOnlyDedup,
                new[]
                {
                    RawBytesRequest(rawBinary, Headers(("Authorization", validBasic)), contentType: "application/octet-stream", expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                    RawBytesRequest(rawBinary, Headers(("Authorization", validBasic)), contentType: "application/octet-stream", expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.SuspectedDuplicate),
                },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 2));

            cases.Add(new MatrixCase(
                "ENC-11-EmptyZeroByteBodyDeduplicatesCleanly",
                "LegacyBasicIntegrationHandler",
                basicAuth,
                hashOnlyDedup,
                new[]
                {
                    RawBytesRequest(Array.Empty<byte>(), Headers(("Authorization", validBasic)), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                    RawBytesRequest(Array.Empty<byte>(), Headers(("Authorization", validBasic)), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.SuspectedDuplicate),
                },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 2));

            cases.Add(new MatrixCase(
                "ENC-12-WhitespaceOnlyBodyDistinctFromEmptyBody",
                "LegacyBasicIntegrationHandler",
                basicAuth,
                hashOnlyDedup,
                new[]
                {
                    RawBytesRequest(Array.Empty<byte>(), Headers(("Authorization", validBasic)), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                    RawRequest("   ", Headers(("Authorization", validBasic)), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                },
                expectedProcessedCount: 2,
                expectedDeliveryCount: 2));

            cases.Add(new MatrixCase(
                "ENC-13-SingleByteBody",
                "LegacyBasicIntegrationHandler",
                basicAuth,
                hashOnlyDedup,
                new[] { RawBytesRequest(new byte[] { 0x31 }, Headers(("Authorization", validBasic)), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded) },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 1));

            cases.Add(new MatrixCase(
                "ENC-14-InvalidContentTypeCharsetDoesNotCrash",
                "LegacyBasicIntegrationHandler",
                basicAuth,
                hashOnlyDedup,
                new[] { RawRequest("{\"ok\":1}", Headers(("Authorization", validBasic)), contentType: "application/json; charset=not-a-real-charset-999", expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded) },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 1));

            cases.Add(new MatrixCase(
                "ENC-15-TrailingNewlineChangesSha256Hash",
                "BodyHashFallbackAlertHandler",
                sharedAuth,
                hashOnlyDedup,
                new[]
                {
                    RawRequest("{\"a\":1}", Headers(("X-Webhook-Token", SharedToken)), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                    RawRequest("{\"a\":1}\n", Headers(("X-Webhook-Token", SharedToken)), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                },
                expectedProcessedCount: 2,
                expectedDeliveryCount: 2));

            cases.Add(new MatrixCase(
                "ENC-16-Utf8BomVsPlainUtf8AreDistinctRawBodies",
                "BodyHashFallbackAlertHandler",
                sharedAuth,
                hashOnlyDedup,
                new[]
                {
                    RawBytesRequest(Encoding.UTF8.GetBytes("{\"x\":1}"), Headers(("X-Webhook-Token", SharedToken)), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                    RawBytesRequest(new byte[] { 0xEF, 0xBB, 0xBF }.Concat(Encoding.UTF8.GetBytes("{\"x\":1}")).ToArray(), Headers(("X-Webhook-Token", SharedToken)), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                },
                expectedProcessedCount: 2,
                expectedDeliveryCount: 2));

            cases.Add(new MatrixCase(
                "ENC-17-InvalidUtf8BytesInRawPayloadStillVerifyAndHash",
                "LegacyBasicIntegrationHandler",
                basicAuth,
                hashOnlyDedup,
                new[] { RawBytesRequest(new byte[] { 0xFF, 0xFE, 0x80, 0x81, 0xC3, 0x28 }, Headers(("Authorization", validBasic)), contentType: "application/octet-stream", expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded) },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 1));

            cases.Add(new MatrixCase(
                "ENC-18-PutMethodAcceptedWhenConfigured",
                "LegacyBasicIntegrationHandler",
                basicAuth,
                basicDedup,
                new[] { RawRequest("{\"upsert\":true}", Headers(("Authorization", validBasic), ("X-Message-Id", "put-1")), method: "PUT", expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded) },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 1));
        }

        private static void AddCustomHmacAndTemplateCases(List<MatrixCase> cases)
        {
            WebhookSecret customSecret = WebhookSecret.FromUtf8(CustomHmacSecret);
            StaticSecretProvider customProvider = new(customSecret);
            DeduplicationOptions customDedup = new("X-Custom-Event-Id", TimeSpan.FromHours(24), TimeSpan.FromMinutes(10));

            IWebhookAuthenticator sha512Auth = new HmacAuthenticator(new HmacAuthOptions(customProvider, "X-Custom-Signature")
            {
                Algorithm = HmacAlgorithm.Sha512,
                Encoding = SignatureEncoding.Base64,
                SignaturePrefix = "sig=",
                Template = SignedPayloadTemplate.Parse("{method}\n{timestamp}\n{body}"),
                Timestamp = TimestampValidation.FromHeader("X-Custom-Timestamp", TimeSpan.FromMinutes(5)),
            });

            cases.Add(new MatrixCase(
                "CUST-01-HmacSha512Base64MethodTimestampBody",
                "CustomHmacSha512Handler",
                sha512Auth,
                customDedup,
                new[]
                {
                    CustomSha512Request("{\"custom\":1}", "POST", Now.ToUnixTimeSeconds().ToString(), "cust-id-1", CustomHmacSecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                    CustomSha512Request("{\"custom\":1}", "POST", Now.AddSeconds(20).ToUnixTimeSeconds().ToString(), "cust-id-1", CustomHmacSecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Duplicate, timeOffset: TimeSpan.FromSeconds(20)),
                },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 2));

            cases.Add(new MatrixCase(
                "CUST-02-HmacSha512MethodMismatchRejected401",
                "CustomHmacSha512Handler",
                sha512Auth,
                customDedup,
                new[] { CustomSha512Request("{\"custom\":2}", "PUT", Now.ToUnixTimeSeconds().ToString(), "cust-id-2", CustomHmacSecret, signMethodOverride: "POST", expectedStatus: 401) },
                expectedProcessedCount: 0,
                expectedDeliveryCount: 0));

            IWebhookAuthenticator sha1HexAuth = new HmacAuthenticator(new HmacAuthOptions(customProvider, "X-Hub-Signature")
            {
                Algorithm = HmacAlgorithm.Sha1,
                Encoding = SignatureEncoding.Hex,
                SignaturePrefix = "sha1=",
            });
            byte[] sha1Body = Encoding.UTF8.GetBytes("{\"legacy\":true}");
            string sha1Sig = "sha1=" + SignatureCodec.Encode(HmacComputer.Compute(HmacAlgorithm.Sha1, Encoding.UTF8.GetBytes(CustomHmacSecret), sha1Body), SignatureEncoding.Hex);
            cases.Add(new MatrixCase(
                "CUST-03-HmacSha1HexAcceptedAndUppercaseAccepted",
                "CustomSha1Handler",
                sha1HexAuth,
                customDedup,
                new[]
                {
                    RawBytesRequest(sha1Body, Headers(("X-Hub-Signature", sha1Sig), ("X-Custom-Event-Id", "sha1-1")), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                    RawBytesRequest(sha1Body, Headers(("X-Hub-Signature", "sha1=" + sha1Sig.Substring(5).ToUpperInvariant()), ("X-Custom-Event-Id", "sha1-2")), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                },
                expectedProcessedCount: 2,
                expectedDeliveryCount: 2));

            IWebhookAuthenticator isoTsAuth = new HmacAuthenticator(new HmacAuthOptions(customProvider, "X-Sig")
            {
                Algorithm = HmacAlgorithm.Sha256,
                Encoding = SignatureEncoding.Hex,
                Template = SignedPayloadTemplate.Parse("{timestamp}|{body}"),
                Timestamp = TimestampValidation.FromHeader("X-Iso-Time", TimeSpan.FromMinutes(5), TimestampFormat.Iso8601),
            });
            string isoTs = Now.ToString("O");
            byte[] isoBody = Encoding.UTF8.GetBytes("{\"iso\":true}");
            string isoSig = SignatureCodec.Encode(HmacComputer.Compute(HmacAlgorithm.Sha256, Encoding.UTF8.GetBytes(CustomHmacSecret), Encoding.UTF8.GetBytes(isoTs + "|").Concat(isoBody).ToArray()), SignatureEncoding.Hex);
            cases.Add(new MatrixCase(
                "CUST-04-Iso8601TimestampTemplateAccepted",
                "CustomIsoHandler",
                isoTsAuth,
                customDedup,
                new[] { RawBytesRequest(isoBody, Headers(("X-Sig", isoSig), ("X-Iso-Time", isoTs), ("X-Custom-Event-Id", "iso-1")), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded) },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 1));

            IWebhookAuthenticator msTsAuth = new HmacAuthenticator(new HmacAuthOptions(customProvider, "X-Sig")
            {
                Algorithm = HmacAlgorithm.Sha256,
                Encoding = SignatureEncoding.Hex,
                Template = SignedPayloadTemplate.Parse("{timestamp}.{body}"),
                Timestamp = TimestampValidation.FromHeader("X-Ms-Time", TimeSpan.FromMinutes(5), TimestampFormat.UnixMilliseconds),
            });
            string msTs = Now.ToUnixTimeMilliseconds().ToString();
            byte[] msBody = Encoding.UTF8.GetBytes("{\"ms\":true}");
            string msSig = SignatureCodec.Encode(HmacComputer.Compute(HmacAlgorithm.Sha256, Encoding.UTF8.GetBytes(CustomHmacSecret), Encoding.UTF8.GetBytes(msTs + ".").Concat(msBody).ToArray()), SignatureEncoding.Hex);
            cases.Add(new MatrixCase(
                "CUST-05-UnixMillisecondsTimestampAccepted",
                "CustomMsHandler",
                msTsAuth,
                customDedup,
                new[] { RawBytesRequest(msBody, Headers(("X-Sig", msSig), ("X-Ms-Time", msTs), ("X-Custom-Event-Id", "ms-1")), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded) },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 1));

            IWebhookAuthenticator tenantTemplateAuth = new HmacAuthenticator(new HmacAuthOptions(customProvider, "X-Sig")
            {
                Algorithm = HmacAlgorithm.Sha256,
                Encoding = SignatureEncoding.Base64,
                Template = SignedPayloadTemplate.Parse("{method}:{header:X-Tenant}:{body}"),
            });
            byte[] tenantBody = Encoding.UTF8.GetBytes("{\"tenant\":\"UK\"}");
            string tenantSig = SignatureCodec.Encode(HmacComputer.Compute(HmacAlgorithm.Sha256, Encoding.UTF8.GetBytes(CustomHmacSecret), Encoding.UTF8.GetBytes("POST:AISI-UK:").Concat(tenantBody).ToArray()), SignatureEncoding.Base64);
            cases.Add(new MatrixCase(
                "CUST-06-CustomSignedHeaderTemplatePasses",
                "CustomTenantHandler",
                tenantTemplateAuth,
                customDedup,
                new[] { RawBytesRequest(tenantBody, Headers(("X-Sig", tenantSig), ("X-Tenant", "AISI-UK"), ("X-Custom-Event-Id", "ten-1")), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded) },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 1));

            cases.Add(new MatrixCase(
                "CUST-07-CustomSignedHeaderTamperedRejected401",
                "CustomTenantHandler",
                tenantTemplateAuth,
                customDedup,
                new[] { RawBytesRequest(tenantBody, Headers(("X-Sig", tenantSig), ("X-Tenant", "EVIL-CO"), ("X-Custom-Event-Id", "ten-2")), expectedStatus: 401) },
                expectedProcessedCount: 0,
                expectedDeliveryCount: 0));

            IWebhookAuthenticator semiAuth = new HmacAuthenticator(new HmacAuthOptions(customProvider, "X-Compound")
            {
                Algorithm = HmacAlgorithm.Sha256,
                Encoding = SignatureEncoding.Hex,
                Extraction = SignatureExtraction.KeyValueElement("hmac", pairSeparator: ';', keyValueSeparator: ':'),
            });
            byte[] semiBody = Encoding.UTF8.GetBytes("{\"semi\":1}");
            string semiSig = SignatureCodec.Encode(HmacComputer.Compute(HmacAlgorithm.Sha256, Encoding.UTF8.GetBytes(CustomHmacSecret), semiBody), SignatureEncoding.Hex);
            cases.Add(new MatrixCase(
                "CUST-08-SemicolonColonCompoundSignatureExtracted",
                "CustomCompoundHandler",
                semiAuth,
                customDedup,
                new[] { RawBytesRequest(semiBody, Headers(("X-Compound", "ver:2;hmac:" + semiSig + ";alg:sha256"), ("X-Custom-Event-Id", "semi-1")), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded) },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 1));

            cases.Add(new MatrixCase(
                "CUST-09-WhitespaceOnlyIdHeaderFallsBackToSha256",
                "CustomHmacSha512Handler",
                sha512Auth,
                customDedup,
                new[]
                {
                    CustomSha512Request("{\"blank\":1}", "POST", Now.ToUnixTimeSeconds().ToString(), "   ", CustomHmacSecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded, expectedSource: DeduplicationKeySource.BodyHashHeaderMissing),
                    CustomSha512Request("{\"blank\":1}", "POST", Now.AddSeconds(5).ToUnixTimeSeconds().ToString(), "   ", CustomHmacSecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.SuspectedDuplicate, expectedSource: DeduplicationKeySource.BodyHashHeaderMissing),
                },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 2));

            string longIdPrefix = new('K', 340);
            cases.Add(new MatrixCase(
                "CUST-10-350CharCustomIdsDifferingAtTailBothProcess",
                "CustomHmacSha512Handler",
                sha512Auth,
                customDedup,
                new[]
                {
                    CustomSha512Request("{\"long\":1}", "POST", Now.ToUnixTimeSeconds().ToString(), longIdPrefix + "-ALPHA", CustomHmacSecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                    CustomSha512Request("{\"long\":1}", "POST", Now.ToUnixTimeSeconds().ToString(), longIdPrefix + "-BRAVO", CustomHmacSecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                },
                expectedProcessedCount: 2,
                expectedDeliveryCount: 2));

            cases.Add(new MatrixCase(
                "CUST-11-CaseSensitiveCustomHeaderIdsBothProcess",
                "CustomHmacSha512Handler",
                sha512Auth,
                customDedup,
                new[]
                {
                    CustomSha512Request("{\"case\":1}", "POST", Now.ToUnixTimeSeconds().ToString(), "Custom_AbC", CustomHmacSecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                    CustomSha512Request("{\"case\":1}", "POST", Now.ToUnixTimeSeconds().ToString(), "Custom_abc", CustomHmacSecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                },
                expectedProcessedCount: 2,
                expectedDeliveryCount: 2));

            string nsBody = "{\"namespace\":\"test\"}";
            string nsSha = DeduplicationKey.ComputeBodyHash(Encoding.UTF8.GetBytes(nsBody));
            cases.Add(new MatrixCase(
                "CUST-12-CustomIdEqualToBodyShaDoesNotCollideWithBodyHashNamespace",
                "CustomHmacSha512Handler",
                sha512Auth,
                customDedup,
                new[]
                {
                    CustomSha512Request(nsBody, "POST", Now.ToUnixTimeSeconds().ToString(), null, CustomHmacSecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded, expectedSource: DeduplicationKeySource.BodyHashHeaderMissing),
                    CustomSha512Request(nsBody, "POST", Now.AddSeconds(5).ToUnixTimeSeconds().ToString(), nsSha, CustomHmacSecret, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded, expectedSource: DeduplicationKeySource.IdHeader),
                },
                expectedProcessedCount: 2,
                expectedDeliveryCount: 2));

            IWebhookAuthenticator hexSecretAuth = new HmacAuthenticator(new HmacAuthOptions(
                new StaticSecretProvider(WebhookSecret.Parse("00112233445566778899aabbccddeeff", SecretEncoding.Hex)),
                "X-Hex-Sig"));
            byte[] hexBody = Encoding.UTF8.GetBytes("{\"hexkey\":true}");
            string hexSig = SignatureCodec.Encode(HmacComputer.Compute(HmacAlgorithm.Sha256, Convert.FromHexString("00112233445566778899aabbccddeeff"), hexBody), SignatureEncoding.Hex);
            cases.Add(new MatrixCase(
                "CUST-13-HexEncodedSecretSigning",
                "CustomHexSecretHandler",
                hexSecretAuth,
                customDedup,
                new[] { RawBytesRequest(hexBody, Headers(("X-Hex-Sig", hexSig), ("X-Custom-Event-Id", "hex-1")), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded) },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 1));

            IWebhookAuthenticator b64SecretAuth = new HmacAuthenticator(new HmacAuthOptions(
                new StaticSecretProvider(WebhookSecret.Parse(Convert.ToBase64String(Encoding.UTF8.GetBytes("raw-b64-key-bytes")), SecretEncoding.Base64)),
                "X-B64-Sig"));
            string b64Sig = SignatureCodec.Encode(HmacComputer.Compute(HmacAlgorithm.Sha256, Encoding.UTF8.GetBytes("raw-b64-key-bytes"), hexBody), SignatureEncoding.Hex);
            cases.Add(new MatrixCase(
                "CUST-14-Base64EncodedSecretSigning",
                "CustomBase64SecretHandler",
                b64SecretAuth,
                customDedup,
                new[] { RawBytesRequest(hexBody, Headers(("X-B64-Sig", b64Sig), ("X-Custom-Event-Id", "b64-1")), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded) },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 1));

            cases.Add(new MatrixCase(
                "CUST-15-WrongSignaturePrefixRejected401",
                "CustomHmacSha512Handler",
                sha512Auth,
                customDedup,
                new[] { RawRequest("{\"badprefix\":1}", Headers(("X-Custom-Signature", "v1=AAAA"), ("X-Custom-Timestamp", Now.ToUnixTimeSeconds().ToString())), expectedStatus: 401) },
                expectedProcessedCount: 0,
                expectedDeliveryCount: 0));
        }

        private static void AddFallbackWindowAndLifecycleCases(List<MatrixCase> cases)
        {
            IWebhookAuthenticator noneAuth = NoneAuthenticator.Instance;
            IWebhookAuthenticator sharedAuth = new SharedSecretAuthenticator(
                new StaticSecretProvider(WebhookSecret.FromUtf8(SharedToken)),
                secretHeader: "X-Webhook-Token");

            cases.Add(new MatrixCase(
                "LIFE-01-NoneAuthenticatorStillDeduplicatesViaSha256",
                "NoneDedupHandler",
                noneAuth,
                DeduplicationOptions.Default,
                new[]
                {
                    RawRequest("{\"anon\":1}", Headers(), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                    RawRequest("{\"anon\":1}", Headers(), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.SuspectedDuplicate),
                },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 2));

            cases.Add(new MatrixCase(
                "LIFE-02-BodyHashExpiresAfter15Minutes",
                "BodyHashFallbackAlertHandler",
                sharedAuth,
                new DeduplicationOptions(null, TimeSpan.FromHours(72), TimeSpan.FromMinutes(15)),
                new[]
                {
                    RawRequest("{\"toggle\":1}", Headers(("X-Webhook-Token", SharedToken)), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                    RawRequest("{\"toggle\":1}", Headers(("X-Webhook-Token", SharedToken)), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.SuspectedDuplicate, timeOffset: TimeSpan.FromMinutes(14)),
                    RawRequest("{\"toggle\":1}", Headers(("X-Webhook-Token", SharedToken)), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded, timeOffset: TimeSpan.FromMinutes(16)),
                },
                expectedProcessedCount: 2,
                expectedDeliveryCount: 3));

            cases.Add(new MatrixCase(
                "LIFE-03-BodyHashWindowZeroDisablesFallbackForRepeatedPings",
                "BodyHashFallbackAlertHandler",
                sharedAuth,
                new DeduplicationOptions(null, TimeSpan.FromHours(72), TimeSpan.Zero),
                new[]
                {
                    RawRequest("{\"ping\":1}", Headers(("X-Webhook-Token", SharedToken)), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                    RawRequest("{\"ping\":1}", Headers(("X-Webhook-Token", SharedToken)), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                    RawRequest("{\"ping\":1}", Headers(("X-Webhook-Token", SharedToken)), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                },
                expectedProcessedCount: 3,
                expectedDeliveryCount: 0));

            cases.Add(new MatrixCase(
                "LIFE-04-IdWindowZeroDisablesExplicitIdOnly",
                "BodyHashFallbackAlertHandler",
                sharedAuth,
                new DeduplicationOptions("X-Event-Id", TimeSpan.Zero, TimeSpan.FromMinutes(15)),
                new[]
                {
                    RawRequest("{\"a\":1}", Headers(("X-Webhook-Token", SharedToken), ("X-Event-Id", "id-disabled")), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                    RawRequest("{\"a\":1}", Headers(("X-Webhook-Token", SharedToken), ("X-Event-Id", "id-disabled")), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                    RawRequest("{\"b\":2}", Headers(("X-Webhook-Token", SharedToken)), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                    RawRequest("{\"b\":2}", Headers(("X-Webhook-Token", SharedToken)), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.SuspectedDuplicate),
                },
                expectedProcessedCount: 3,
                expectedDeliveryCount: 2));

            cases.Add(new MatrixCase(
                "LIFE-05-BothWindowsZeroPreservesFailureCapture",
                "BodyHashFallbackAlertHandler",
                sharedAuth,
                new DeduplicationOptions("X-Event-Id", TimeSpan.Zero, TimeSpan.Zero),
                new[]
                {
                    RawRequest("{\"fail\":1}", Headers(("X-Webhook-Token", SharedToken), ("X-Event-Id", "e1")), throwInHandler: true, expectedStatus: 202, expectedOutcome: DeliveryExecutionOutcome.Failed),
                    RawRequest("{\"fail\":1}", Headers(("X-Webhook-Token", SharedToken), ("X-Event-Id", "e1")), throwInHandler: true, expectedStatus: 202, expectedOutcome: DeliveryExecutionOutcome.Failed),
                },
                expectedProcessedCount: 2,
                expectedDeliveryCount: 2));

            cases.Add(new MatrixCase(
                "LIFE-06-Status202AcceptedMarksSucceeded",
                "BodyHashFallbackAlertHandler",
                sharedAuth,
                new DeduplicationOptions("X-Event-Id", TimeSpan.FromHours(24), TimeSpan.FromMinutes(15)),
                new[]
                {
                    RawRequest("{\"async\":1}", Headers(("X-Webhook-Token", SharedToken), ("X-Event-Id", "acc-202")), handlerStatus: 202, expectedStatus: 202, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                    RawRequest("{\"async\":1}", Headers(("X-Webhook-Token", SharedToken), ("X-Event-Id", "acc-202")), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Duplicate),
                },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 2));

            cases.Add(new MatrixCase(
                "LIFE-07-Status204NoContentMarksSucceeded",
                "BodyHashFallbackAlertHandler",
                sharedAuth,
                new DeduplicationOptions("X-Event-Id", TimeSpan.FromHours(24), TimeSpan.FromMinutes(15)),
                new[]
                {
                    RawRequest("{\"noop\":1}", Headers(("X-Webhook-Token", SharedToken), ("X-Event-Id", "acc-204")), handlerStatus: 204, expectedStatus: 204, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                    RawRequest("{\"noop\":1}", Headers(("X-Webhook-Token", SharedToken), ("X-Event-Id", "acc-204")), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Duplicate),
                },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 2));

            cases.Add(new MatrixCase(
                "LIFE-08-Status500WithoutThrowReleasesClaim",
                "BodyHashFallbackAlertHandler",
                sharedAuth,
                new DeduplicationOptions("X-Event-Id", TimeSpan.FromHours(24), TimeSpan.FromMinutes(15)),
                new[]
                {
                    RawRequest("{\"err\":1}", Headers(("X-Webhook-Token", SharedToken), ("X-Event-Id", "err-500")), handlerStatus: 500, expectedStatus: 500, expectedOutcome: DeliveryExecutionOutcome.HandlerReturnedError),
                    RawRequest("{\"err\":1}", Headers(("X-Webhook-Token", SharedToken), ("X-Event-Id", "err-500")), handlerStatus: 200, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                },
                expectedProcessedCount: 2,
                expectedDeliveryCount: 1));

            cases.Add(new MatrixCase(
                "LIFE-09-Status409WithoutThrowReleasesClaim",
                "BodyHashFallbackAlertHandler",
                sharedAuth,
                new DeduplicationOptions("X-Event-Id", TimeSpan.FromHours(24), TimeSpan.FromMinutes(15)),
                new[]
                {
                    RawRequest("{\"conflict\":1}", Headers(("X-Webhook-Token", SharedToken), ("X-Event-Id", "err-409")), handlerStatus: 409, expectedStatus: 409, expectedOutcome: DeliveryExecutionOutcome.HandlerReturnedError),
                    RawRequest("{\"conflict\":1}", Headers(("X-Webhook-Token", SharedToken), ("X-Event-Id", "err-409")), handlerStatus: 200, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                },
                expectedProcessedCount: 2,
                expectedDeliveryCount: 1));

            cases.Add(new MatrixCase(
                "LIFE-10-TenWideBurstOnSha256FallbackRunsOnce",
                "BodyHashFallbackAlertHandler",
                sharedAuth,
                new DeduplicationOptions(null, TimeSpan.FromHours(72), TimeSpan.FromMinutes(15)),
                new[] { RawRequest("{\"delta\":-10}", Headers(("X-Webhook-Token", SharedToken)), burstWidth: 10) }));

            cases.Add(new MatrixCase(
                "LIFE-11-CrossWebhookSameBodyHashIsolated",
                "BodyHashFallbackAlertHandler",
                sharedAuth,
                new DeduplicationOptions(null, TimeSpan.FromHours(72), TimeSpan.FromMinutes(15)),
                new[]
                {
                    RawRequest("{\"shared\":1}", Headers(("X-Webhook-Token", SharedToken)), webhookId: Guid.NewGuid(), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                    RawRequest("{\"shared\":1}", Headers(("X-Webhook-Token", SharedToken)), webhookId: Guid.NewGuid(), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                },
                expectedProcessedCount: 2,
                expectedDeliveryCount: 2));

            cases.Add(new MatrixCase(
                "LIFE-12-BodyHashFailureThenRetryConvergesOnOneRow",
                "BodyHashFallbackAlertHandler",
                sharedAuth,
                new DeduplicationOptions(null, TimeSpan.FromHours(72), TimeSpan.FromMinutes(15)),
                new[]
                {
                    RawRequest("{\"retryhash\":1}", Headers(("X-Webhook-Token", SharedToken)), throwInHandler: true, expectedStatus: 202, expectedOutcome: DeliveryExecutionOutcome.Failed),
                    RawRequest("{\"retryhash\":1}", Headers(("X-Webhook-Token", SharedToken)), throwInHandler: false, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded, timeOffset: TimeSpan.FromSeconds(15)),
                    RawRequest("{\"retryhash\":1}", Headers(("X-Webhook-Token", SharedToken)), throwInHandler: false, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.SuspectedDuplicate, timeOffset: TimeSpan.FromMinutes(1)),
                },
                expectedProcessedCount: 2,
                expectedDeliveryCount: 2,
                expectedFinalStatuses: new[] { DeliveryStatus.Succeeded, DeliveryStatus.SuspectedDuplicate }));

            cases.Add(new MatrixCase(
                "LIFE-13-DiscardedSuspectedDuplicateKeepsOriginalActive",
                "BodyHashFallbackAlertHandler",
                sharedAuth,
                new DeduplicationOptions(null, TimeSpan.FromHours(72), TimeSpan.FromMinutes(15)),
                new[]
                {
                    RawRequest("{\"keep\":1}", Headers(("X-Webhook-Token", SharedToken)), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                    RawRequest("{\"keep\":1}", Headers(("X-Webhook-Token", SharedToken)), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.SuspectedDuplicate, timeOffset: TimeSpan.FromMinutes(2)),
                    DiscardStep(1, TimeSpan.FromMinutes(3)),
                    RawRequest("{\"keep\":1}", Headers(("X-Webhook-Token", SharedToken)), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.SuspectedDuplicate, timeOffset: TimeSpan.FromMinutes(5)),
                },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 3,
                expectedFinalStatuses: new[] { DeliveryStatus.Succeeded, DeliveryStatus.Discarded, DeliveryStatus.SuspectedDuplicate }));

            cases.Add(new MatrixCase(
                "LIFE-14-DiscardedBodyHashOriginalParksNextAsSuspectedDuplicate",
                "BodyHashFallbackAlertHandler",
                sharedAuth,
                new DeduplicationOptions(null, TimeSpan.FromHours(72), TimeSpan.FromMinutes(15)),
                new[]
                {
                    RawRequest("{\"disc\":1}", Headers(("X-Webhook-Token", SharedToken)), throwInHandler: true, expectedStatus: 202, expectedOutcome: DeliveryExecutionOutcome.Failed),
                    DiscardStep(0, TimeSpan.FromMinutes(1)),
                    RawRequest("{\"disc\":1}", Headers(("X-Webhook-Token", SharedToken)), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.SuspectedDuplicate, timeOffset: TimeSpan.FromMinutes(4)),
                },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 2,
                expectedFinalStatuses: new[] { DeliveryStatus.Discarded, DeliveryStatus.SuspectedDuplicate }));

            cases.Add(new MatrixCase(
                "LIFE-15-ManualReplayOnBodyHashRowBlocksImmediateDuplicate",
                "BodyHashFallbackAlertHandler",
                sharedAuth,
                new DeduplicationOptions(null, TimeSpan.FromHours(72), TimeSpan.FromMinutes(15)),
                new[]
                {
                    RawRequest("{\"manhash\":1}", Headers(("X-Webhook-Token", SharedToken)), throwInHandler: true, expectedStatus: 202, expectedOutcome: DeliveryExecutionOutcome.Failed),
                    ManualReplayStep(0, TimeSpan.FromMinutes(2)),
                    RawRequest("{\"manhash\":1}", Headers(("X-Webhook-Token", SharedToken)), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.SuspectedDuplicate, timeOffset: TimeSpan.FromMinutes(4)),
                },
                expectedProcessedCount: 1,
                expectedDeliveryCount: 2,
                expectedFinalStatuses: new[] { DeliveryStatus.Succeeded, DeliveryStatus.SuspectedDuplicate }));

            cases.Add(new MatrixCase(
                "LIFE-16-ChunkedTransferWithoutContentLengthStillEnforcesBodyCap",
                "BodyHashFallbackAlertHandler",
                sharedAuth,
                DeduplicationOptions.Default,
                new[] { RawRequest(new string('Z', 2000), Headers(("X-Webhook-Token", SharedToken)), declaredContentLength: null, expectedStatus: 413) },
                maxBodyLength: 1024,
                expectedProcessedCount: 0,
                expectedDeliveryCount: 0));

            cases.Add(new MatrixCase(
                "LIFE-17-LyingSmallContentLengthStillEnforcesActualStreamCap",
                "BodyHashFallbackAlertHandler",
                sharedAuth,
                DeduplicationOptions.Default,
                new[] { RawRequest(new string('Y', 2000), Headers(("X-Webhook-Token", SharedToken)), declaredContentLength: 10, expectedStatus: 413) },
                maxBodyLength: 1024,
                expectedProcessedCount: 0,
                expectedDeliveryCount: 0));

            cases.Add(new MatrixCase(
                "LIFE-18-BodyAtExactCapAccepted",
                "BodyHashFallbackAlertHandler",
                sharedAuth,
                DeduplicationOptions.Default,
                new[] { RawRequest(new string('X', 1024), Headers(("X-Webhook-Token", SharedToken)), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded) },
                maxBodyLength: 1024,
                expectedProcessedCount: 1,
                expectedDeliveryCount: 1));

            cases.Add(new MatrixCase(
                "LIFE-19-BodyOneByteOverCapRejected413",
                "BodyHashFallbackAlertHandler",
                sharedAuth,
                DeduplicationOptions.Default,
                new[] { RawRequest(new string('X', 1025), Headers(("X-Webhook-Token", SharedToken)), expectedStatus: 413) },
                maxBodyLength: 1024,
                expectedProcessedCount: 0,
                expectedDeliveryCount: 0));

            cases.Add(new MatrixCase(
                "LIFE-20-ShortOneMinuteBodyHashWindowExpiresAt61Seconds",
                "BodyHashFallbackAlertHandler",
                sharedAuth,
                new DeduplicationOptions(null, TimeSpan.FromHours(72), TimeSpan.FromMinutes(1)),
                new[]
                {
                    RawRequest("{\"shortwin\":1}", Headers(("X-Webhook-Token", SharedToken)), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded),
                    RawRequest("{\"shortwin\":1}", Headers(("X-Webhook-Token", SharedToken)), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.SuspectedDuplicate, timeOffset: TimeSpan.FromSeconds(59)),
                    RawRequest("{\"shortwin\":1}", Headers(("X-Webhook-Token", SharedToken)), expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded, timeOffset: TimeSpan.FromSeconds(61)),
                },
                expectedProcessedCount: 2,
                expectedDeliveryCount: 3));
        }

        private static void AddCustomErpPayloadCases(List<MatrixCase> cases)
        {
            IWebhookAuthenticator gitHubAuth = new HmacAuthenticator(WebhookAuthPresets.GitHub(
                new StaticSecretProvider(WebhookSecret.FromUtf8(GitHubSecret))));
            DeduplicationOptions customIdDedup = new("X-ERP-Delivery-Id", TimeSpan.FromHours(72), TimeSpan.FromMinutes(15));

            string twentyFiveLines = string.Join(",", Enumerable.Range(1, 25).Select(i => $"{{\"InventoryID\":\"SKU-{i:D4}\",\"OrderQty\":{i},\"UnitPrice\":{(i * 12.5m):0.00}}}"));
            string soOrderPayload = $"{{\"OrderType\":\"SO\",\"CustomerID\":\"ACMEUK\",\"CurrencyID\":\"GBP\",\"Details\":[{twentyFiveLines}]}}";

            string deeplyNested = string.Concat(Enumerable.Repeat("{\"n\":", 20)) + "\"leaf\"" + new string('}', 20);
            string largeBatch = "{\"batch\":[" + string.Join(",", Enumerable.Range(1, 1500).Select(i => $"{{\"id\":{i},\"sku\":\"PART-{i:D5}\",\"qty\":{i % 17}}}")) + "]}";

            (string Code, string DeliveryId, string Body, string ContentType)[] erpPayloads =
            {
                ("ERP-01-SalesOrder25Lines", "erp-so-25", soOrderPayload, "application/json"),
                ("ERP-02-StockItemSpecialChars", "erp-stk-1", "{\"InventoryID\":\"BOLT-M8/10\\\"\",\"Descr\":\"Stainless 'A4' & Zinc <> 100%\"}", "application/json"),
                ("ERP-03-InventoryNegativeAdjustment", "erp-adj-neg", "{\"RefNbr\":\"ADJ0042\",\"Warehouse\":\"MAIN\",\"Qty\":-42.5}", "application/json"),
                ("ERP-04-UkCustomerAddressPoundSign", "erp-cust-uk", "{\"AcctCD\":\"AISIDEV\",\"Address\":\"10 Downing St, London SW1A 2AA\",\"CreditLimit\":\"£50,000.00\"}", "application/json"),
                ("ERP-05-PaymentReceiptNestedMetadata", "erp-pay-1", "{\"DocType\":\"PMT\",\"Amount\":1299.99,\"Meta\":{\"gateway\":\"stripe\",\"retries\":[1,2],\"tags\":{\"vip\":true}}}", "application/json"),
                ("ERP-06-Large128KbBatchPayload", "erp-batch-128k", largeBatch, "application/json"),
                ("ERP-07-DeeplyNested20Levels", "erp-nest-20", deeplyNested, "application/json"),
                ("ERP-08-JsonArrayRoot", "erp-arr-root", "[{\"event\":\"a\"},{\"event\":\"b\"},{\"event\":\"c\"}]", "application/json"),
                ("ERP-09-JsonScalarString", "erp-scalar-str", "\"ok\"", "application/json"),
                ("ERP-10-JsonScalarNumber", "erp-scalar-num", "12345", "application/json"),
                ("ERP-11-NdjsonStream", "erp-ndjson", "{\"seq\":1}\n{\"seq\":2}\n{\"seq\":3}\n", "application/x-ndjson"),
                ("ERP-12-UnicodeDeliveryIdWithNoisyHeaders", "ord-£-2026-αβγ", "{\"unicodeId\":true}", "application/json"),
            };

            foreach ((string code, string deliveryId, string body, string contentType) in erpPayloads)
            {
                byte[] bytes = Encoding.UTF8.GetBytes(body);
                string sig = "sha256=" + SignatureCodec.Encode(
                    HmacComputer.Compute(HmacAlgorithm.Sha256, Encoding.UTF8.GetBytes(GitHubSecret), bytes),
                    SignatureEncoding.Hex);

                Dictionary<string, IReadOnlyList<string>> headers = Headers(
                    ("X-Hub-Signature-256", sig),
                    ("X-ERP-Delivery-Id", deliveryId),
                    ("X-Forwarded-Proto", "https"),
                    ("X-Request-Id", Guid.NewGuid().ToString("N")),
                    ("X-Correlation-Id", "corr-" + code),
                    ("User-Agent", "AISI-Stress-Tester/1.0"),
                    ("X-Custom-Source", "erp-matrix"));

                cases.Add(new MatrixCase(
                    code,
                    "DedupSmokeTestHandler",
                    gitHubAuth,
                    customIdDedup,
                    new[]
                    {
                        RawBytesRequest(bytes, headers, contentType: contentType, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Succeeded, expectedSource: DeduplicationKeySource.IdHeader),
                        RawBytesRequest(bytes, headers, contentType: contentType, expectedStatus: 200, expectedOutcome: DeliveryExecutionOutcome.Duplicate, expectedSource: DeduplicationKeySource.IdHeader, timeOffset: TimeSpan.FromSeconds(10)),
                    },
                    expectedProcessedCount: 1,
                    expectedDeliveryCount: 2));
            }
        }
        #endregion

        #region Request factories
        private static RequestStep GitHubRequest(
            string body,
            string eventName,
            string? deliveryId,
            string secret,
            string? headerNameOverride = null,
            bool omitPrefix = false,
            int expectedStatus = 200,
            int handlerStatus = 200,
            DeliveryExecutionOutcome? expectedOutcome = null,
            DeduplicationKeySource? expectedSource = null,
            TimeSpan timeOffset = default)
        {
            byte[] bytes = Encoding.UTF8.GetBytes(body);
            string hex = SignatureCodec.Encode(
                HmacComputer.Compute(HmacAlgorithm.Sha256, Encoding.UTF8.GetBytes(secret), bytes),
                SignatureEncoding.Hex);

            var headers = new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase)
            {
                ["X-Hub-Signature-256"] = new[] { omitPrefix ? hex : "sha256=" + hex },
                ["X-GitHub-Event"] = new[] { eventName },
            };

            if (deliveryId is object)
            {
                headers[headerNameOverride ?? "X-GitHub-Delivery"] = new[] { deliveryId };
            }

            return new RequestStep(
                bytes,
                headers,
                expectedStatus,
                handlerStatus: handlerStatus,
                expectedOutcome: expectedOutcome,
                expectedKeySource: expectedSource,
                timeOffset: timeOffset);
        }

        private static RequestStep ShopifyRequest(
            string body,
            string topic,
            string? webhookId,
            string secret,
            string? eventId = null,
            string[]? repeatIdValues = null,
            string? signDifferentBody = null,
            bool throwInHandler = false,
            int burstWidth = 0,
            int expectedStatus = 200,
            DeliveryExecutionOutcome? expectedOutcome = null,
            DeduplicationKeySource? expectedSource = null,
            TimeSpan timeOffset = default)
        {
            return ShopifyBytesRequest(
                Encoding.UTF8.GetBytes(body),
                topic,
                webhookId,
                secret,
                eventId,
                repeatIdValues,
                signDifferentBody is null ? null : Encoding.UTF8.GetBytes(signDifferentBody),
                throwInHandler,
                burstWidth,
                expectedStatus,
                expectedOutcome,
                expectedSource,
                timeOffset);
        }

        private static RequestStep ShopifyBytesRequest(
            byte[] bytes,
            string topic,
            string? webhookId,
            string secret,
            string? eventId = null,
            string[]? repeatIdValues = null,
            byte[]? signDifferentBytes = null,
            bool throwInHandler = false,
            int burstWidth = 0,
            int expectedStatus = 200,
            DeliveryExecutionOutcome? expectedOutcome = null,
            DeduplicationKeySource? expectedSource = null,
            TimeSpan timeOffset = default)
        {
            string b64 = SignatureCodec.Encode(
                HmacComputer.Compute(HmacAlgorithm.Sha256, Encoding.UTF8.GetBytes(secret), signDifferentBytes ?? bytes),
                SignatureEncoding.Base64);

            var headers = new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase)
            {
                ["X-Shopify-Hmac-Sha256"] = new[] { b64 },
                ["X-Shopify-Topic"] = new[] { topic },
                ["X-Shopify-Shop-Domain"] = new[] { "aisi-dev.myshopify.com" },
            };

            if (repeatIdValues is object)
            {
                headers["X-Shopify-Webhook-Id"] = repeatIdValues;
            }
            else if (webhookId is object)
            {
                headers["X-Shopify-Webhook-Id"] = new[] { webhookId };
            }

            if (eventId is object)
            {
                headers["X-Shopify-Event-Id"] = new[] { eventId };
            }

            return new RequestStep(
                bytes,
                headers,
                expectedStatus,
                throwInHandler: throwInHandler,
                action: burstWidth > 0 ? StepAction.ConcurrentBurst : StepAction.Send,
                burstWidth: burstWidth,
                expectedOutcome: expectedOutcome,
                expectedKeySource: expectedSource,
                timeOffset: timeOffset);
        }

        private static RequestStep StripeRequest(
            string body,
            long timestamp,
            string secret,
            bool extraDecoyV1 = false,
            bool throwInHandler = false,
            int handlerStatus = 200,
            int expectedStatus = 200,
            DeliveryExecutionOutcome? expectedOutcome = null,
            DeduplicationKeySource? expectedSource = null,
            TimeSpan timeOffset = default)
        {
            byte[] bytes = Encoding.UTF8.GetBytes(body);
            byte[] signed = Encoding.UTF8.GetBytes(timestamp + ".").Concat(bytes).ToArray();
            string v1 = SignatureCodec.Encode(
                HmacComputer.Compute(HmacAlgorithm.Sha256, Encoding.UTF8.GetBytes(secret), signed),
                SignatureEncoding.Hex);

            string sigHeader = extraDecoyV1
                ? $"t={timestamp},v1={new string('0', 64)},v1={v1}"
                : $"t={timestamp},v1={v1}";

            return new RequestStep(
                bytes,
                Headers(("Stripe-Signature", sigHeader)),
                expectedStatus,
                handlerStatus: handlerStatus,
                throwInHandler: throwInHandler,
                expectedOutcome: expectedOutcome,
                expectedKeySource: expectedSource,
                timeOffset: timeOffset);
        }

        private static RequestStep SvixRequest(
            string body,
            string messageId,
            long timestamp,
            string whsecSecret,
            string headerPrefix = "webhook",
            bool prependDecoyV1 = false,
            bool appendUnknownV2 = false,
            string? overrideHeaderIdAfterSigning = null,
            bool throwInHandler = false,
            int burstWidth = 0,
            int expectedStatus = 200,
            DeliveryExecutionOutcome? expectedOutcome = null,
            DeduplicationKeySource? expectedSource = null,
            TimeSpan timeOffset = default)
        {
            byte[] bodyBytes = Encoding.UTF8.GetBytes(body);
            byte[] key = Convert.FromBase64String(whsecSecret.Substring("whsec_".Length));
            byte[] signed = Encoding.UTF8.GetBytes($"{messageId}.{timestamp}.").Concat(bodyBytes).ToArray();
            string b64 = SignatureCodec.Encode(HmacComputer.Compute(HmacAlgorithm.Sha256, key, signed), SignatureEncoding.Base64);

            string sigValue = "v1," + b64;
            if (prependDecoyV1)
            {
                sigValue = "v1," + Convert.ToBase64String(new byte[32]) + " " + sigValue;
            }

            if (appendUnknownV2)
            {
                sigValue = sigValue + " v2,ignoredsignature";
            }

            var headers = Headers(
                (headerPrefix + "-id", overrideHeaderIdAfterSigning ?? messageId),
                (headerPrefix + "-timestamp", timestamp.ToString()),
                (headerPrefix + "-signature", sigValue));

            return new RequestStep(
                bodyBytes,
                headers,
                expectedStatus,
                throwInHandler: throwInHandler,
                action: burstWidth > 0 ? StepAction.ConcurrentBurst : StepAction.Send,
                burstWidth: burstWidth,
                expectedOutcome: expectedOutcome,
                expectedKeySource: expectedSource,
                timeOffset: timeOffset);
        }

        private static RequestStep WooRequest(
            string body,
            string topic,
            string resource,
            string deliveryId,
            string secret,
            string contentType = "application/json",
            int expectedStatus = 200,
            DeliveryExecutionOutcome? expectedOutcome = null,
            DeduplicationKeySource? expectedSource = null)
        {
            byte[] bytes = Encoding.UTF8.GetBytes(body);
            string b64 = SignatureCodec.Encode(
                HmacComputer.Compute(HmacAlgorithm.Sha256, Encoding.UTF8.GetBytes(secret), bytes),
                SignatureEncoding.Base64);

            var headers = Headers(
                ("X-WC-Webhook-Signature", b64),
                ("X-WC-Webhook-Topic", topic),
                ("X-WC-Webhook-Resource", resource),
                ("X-WC-Webhook-Delivery-ID", deliveryId));

            return new RequestStep(
                bytes,
                headers,
                expectedStatus,
                contentType: contentType,
                expectedOutcome: expectedOutcome,
                expectedKeySource: expectedSource);
        }

        private static RequestStep JwtRequest(
            string body,
            byte[] key,
            HmacAlgorithm algorithm,
            string audience,
            long exp,
            long? nbf = null,
            string? deliveryId = null,
            string? signDifferentBody = null,
            (string Name, string Value)? extraHeader = null,
            int handlerStatus = 200,
            int expectedStatus = 200,
            DeliveryExecutionOutcome? expectedOutcome = null,
            DeduplicationKeySource? expectedSource = null,
            TimeSpan timeOffset = default)
        {
            byte[] bodyBytes = Encoding.UTF8.GetBytes(body);
            byte[] hashedBytes = signDifferentBody is null ? bodyBytes : Encoding.UTF8.GetBytes(signDifferentBody);
            string bh = JwtTestTokens.BodyHash(hashedBytes);

            string payloadJson = nbf.HasValue
                ? $"{{\"aud\":\"{audience}\",\"exp\":{exp},\"nbf\":{nbf.Value},\"bh\":\"{bh}\"}}"
                : $"{{\"aud\":\"{audience}\",\"exp\":{exp},\"bh\":\"{bh}\"}}";

            string token = JwtTestTokens.Compact(algorithm, key, payloadJson);
            var headers = Headers(("Authorization", "Bearer " + token));

            if (deliveryId is object)
            {
                headers["X-Partner-Delivery-Id"] = new[] { deliveryId };
            }

            if (extraHeader.HasValue)
            {
                headers[extraHeader.Value.Name] = new[] { extraHeader.Value.Value };
            }

            return new RequestStep(
                bodyBytes,
                headers,
                expectedStatus,
                handlerStatus: handlerStatus,
                expectedOutcome: expectedOutcome,
                expectedKeySource: expectedSource,
                timeOffset: timeOffset);
        }

        private static RequestStep CustomSha512Request(
            string body,
            string method,
            string timestamp,
            string? eventId,
            string secret,
            string? signMethodOverride = null,
            int expectedStatus = 200,
            DeliveryExecutionOutcome? expectedOutcome = null,
            DeduplicationKeySource? expectedSource = null,
            TimeSpan timeOffset = default)
        {
            byte[] bodyBytes = Encoding.UTF8.GetBytes(body);
            byte[] signed = Encoding.UTF8.GetBytes($"{signMethodOverride ?? method}\n{timestamp}\n").Concat(bodyBytes).ToArray();
            string b64 = SignatureCodec.Encode(
                HmacComputer.Compute(HmacAlgorithm.Sha512, Encoding.UTF8.GetBytes(secret), signed),
                SignatureEncoding.Base64);

            var headers = Headers(
                ("X-Custom-Signature", "sig=" + b64),
                ("X-Custom-Timestamp", timestamp));

            if (eventId is object)
            {
                headers["X-Custom-Event-Id"] = new[] { eventId };
            }

            return new RequestStep(
                bodyBytes,
                headers,
                expectedStatus,
                method: method,
                expectedOutcome: expectedOutcome,
                expectedKeySource: expectedSource,
                timeOffset: timeOffset);
        }

        private static RequestStep RawRequest(
            string body,
            Dictionary<string, IReadOnlyList<string>> headers,
            string method = "POST",
            string contentType = "application/json",
            long? declaredContentLength = -1,
            bool throwInHandler = false,
            int burstWidth = 0,
            Guid? webhookId = null,
            int handlerStatus = 200,
            int expectedStatus = 200,
            DeliveryExecutionOutcome? expectedOutcome = null,
            DeduplicationKeySource? expectedSource = null,
            TimeSpan timeOffset = default)
        {
            byte[] bytes = Encoding.UTF8.GetBytes(body);
            return RawBytesRequest(
                bytes,
                headers,
                method,
                contentType,
                declaredContentLength == -1 ? bytes.LongLength : declaredContentLength,
                throwInHandler,
                burstWidth,
                webhookId,
                handlerStatus,
                expectedStatus,
                expectedOutcome,
                expectedSource,
                timeOffset);
        }

        private static RequestStep RawBytesRequest(
            byte[] bytes,
            Dictionary<string, IReadOnlyList<string>> headers,
            string method = "POST",
            string contentType = "application/json",
            long? declaredContentLength = -1,
            bool throwInHandler = false,
            int burstWidth = 0,
            Guid? webhookId = null,
            int handlerStatus = 200,
            int expectedStatus = 200,
            DeliveryExecutionOutcome? expectedOutcome = null,
            DeduplicationKeySource? expectedSource = null,
            TimeSpan timeOffset = default)
        {
            return new RequestStep(
                bytes,
                headers,
                expectedStatus,
                method: method,
                contentType: contentType,
                declaredContentLength: declaredContentLength == -1 ? bytes.LongLength : declaredContentLength,
                throwInHandler: throwInHandler,
                action: burstWidth > 0 ? StepAction.ConcurrentBurst : StepAction.Send,
                burstWidth: burstWidth,
                webhookId: webhookId,
                handlerStatus: handlerStatus,
                expectedOutcome: expectedOutcome,
                expectedKeySource: expectedSource,
                timeOffset: timeOffset);
        }

        private static RequestStep ManualReplayStep(int deliveryIndex, TimeSpan timeOffset) =>
            new(Array.Empty<byte>(), Headers(), 200, action: StepAction.ManualReplaySucceeded, targetDeliveryIndex: deliveryIndex, timeOffset: timeOffset);

        private static RequestStep DiscardStep(int deliveryIndex, TimeSpan timeOffset) =>
            new(Array.Empty<byte>(), Headers(), 200, action: StepAction.Discard, targetDeliveryIndex: deliveryIndex, timeOffset: timeOffset);

        private static Dictionary<string, IReadOnlyList<string>> Headers(params (string Name, string Value)[] pairs)
        {
            var dict = new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase);
            foreach ((string name, string value) in pairs)
            {
                dict[name] = new[] { value };
            }

            return dict;
        }
        #endregion

        #region Models
        public enum StepAction
        {
            Send = 1,
            ManualReplaySucceeded = 2,
            Discard = 3,
            ConcurrentBurst = 4,
        }

        public sealed class MatrixCase
        {
            public MatrixCase(
                string id,
                string handlerName,
                IWebhookAuthenticator authenticator,
                DeduplicationOptions dedupOptions,
                IReadOnlyList<RequestStep> steps,
                int maxBodyLength = BoundedBodyReader.DefaultMaxLength,
                Func<WebhookAuthContext, string?>? extractHandlerKey = null,
                int? expectedProcessedCount = null,
                int? expectedDeliveryCount = null,
                DeliveryStatus[]? expectedFinalStatuses = null)
            {
                Id = id;
                HandlerName = handlerName;
                Authenticator = authenticator;
                DedupOptions = dedupOptions;
                Steps = steps;
                MaxBodyLength = maxBodyLength;
                ExtractHandlerKey = extractHandlerKey;
                ExpectedProcessedCount = expectedProcessedCount;
                ExpectedDeliveryCount = expectedDeliveryCount;
                ExpectedFinalStatuses = expectedFinalStatuses;
            }

            public string Id { get; }

            public string HandlerName { get; }

            public IWebhookAuthenticator Authenticator { get; }

            public DeduplicationOptions DedupOptions { get; }

            public IReadOnlyList<RequestStep> Steps { get; }

            public int MaxBodyLength { get; }

            public Func<WebhookAuthContext, string?>? ExtractHandlerKey { get; }

            public int? ExpectedProcessedCount { get; }

            public int? ExpectedDeliveryCount { get; }

            public DeliveryStatus[]? ExpectedFinalStatuses { get; }

            public override string ToString() => Id;
        }

        public sealed class RequestStep
        {
            public RequestStep(
                byte[] body,
                Dictionary<string, IReadOnlyList<string>> headers,
                int expectedHttpStatus,
                string method = "POST",
                string contentType = "application/json",
                long? declaredContentLength = -1,
                bool throwInHandler = false,
                StepAction action = StepAction.Send,
                int targetDeliveryIndex = 0,
                int burstWidth = 0,
                Guid? webhookId = null,
                int handlerStatus = 200,
                DeliveryExecutionOutcome? expectedOutcome = null,
                DeduplicationKeySource? expectedKeySource = null,
                TimeSpan timeOffset = default)
            {
                Body = body;
                Headers = headers;
                ExpectedHttpStatus = expectedHttpStatus;
                Method = method;
                ContentType = contentType;
                DeclaredContentLength = declaredContentLength == -1 ? body.LongLength : declaredContentLength;
                ThrowInHandler = throwInHandler;
                Action = action;
                TargetDeliveryIndex = targetDeliveryIndex;
                BurstWidth = burstWidth;
                WebhookId = webhookId;
                HandlerStatusCode = handlerStatus;
                ExpectedOutcome = expectedOutcome;
                ExpectedKeySource = expectedKeySource;
                TimeOffset = timeOffset;
            }

            public byte[] Body { get; }

            public Dictionary<string, IReadOnlyList<string>> Headers { get; }

            public int ExpectedHttpStatus { get; }

            public string Method { get; }

            public string ContentType { get; }

            public long? DeclaredContentLength { get; }

            public bool ThrowInHandler { get; }

            public StepAction Action { get; }

            public int TargetDeliveryIndex { get; }

            public int BurstWidth { get; }

            public Guid? WebhookId { get; }

            public int HandlerStatusCode { get; }

            public DeliveryExecutionOutcome? ExpectedOutcome { get; }

            public DeduplicationKeySource? ExpectedKeySource { get; }

            public TimeSpan TimeOffset { get; }
        }
        #endregion
    }
}
