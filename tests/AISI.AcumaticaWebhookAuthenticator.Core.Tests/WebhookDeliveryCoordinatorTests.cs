// Copyright (c) 2026 AISI Dev Co. Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using AISI.AcumaticaWebhookAuthenticator.Authentication;
using AISI.AcumaticaWebhookAuthenticator.Deduplication;
using Xunit;

namespace AISI.AcumaticaWebhookAuthenticator.Tests
{
    public class WebhookDeliveryCoordinatorTests
    {
        private static readonly DateTimeOffset BaseTime = new(2026, 12, 8, 12, 0, 0, TimeSpan.Zero);

        [Fact]
        public async Task ExplicitIdDuplicateIsBlockedClearsSucceededBodyAndPreservesDuplicateBodyForRecovery()
        {
            var store = new InMemoryWebhookDeliveryStore();
            DateTimeOffset clock = BaseTime;
            var coordinator = new WebhookDeliveryCoordinator(store, () => clock);
            var options = new DeduplicationOptions("X-Shopify-Webhook-Id", TimeSpan.FromHours(72), TimeSpan.FromMinutes(15));

            int processed = 0;
            WebhookAuthContext first = RequestBuilder.Post()
                .WithHeader("X-Shopify-Webhook-Id", "wh-100")
                .WithBody("{\"order\":100}")
                .ReceivedAt(clock)
                .Build();

            DeliveryExecutionResult firstResult = await RunAsync(coordinator, first, options, () =>
            {
                processed++;
                return Task.CompletedTask;
            });

            clock = BaseTime.AddMinutes(5);
            WebhookAuthContext second = RequestBuilder.Post()
                .WithHeader("X-Shopify-Webhook-Id", "wh-100")
                .WithBody("{\"order\":100}")
                .ReceivedAt(clock)
                .Build();

            DeliveryExecutionResult secondResult = await RunAsync(coordinator, second, options, () =>
            {
                processed++;
                return Task.CompletedTask;
            });

            Assert.Equal(DeliveryExecutionOutcome.Succeeded, firstResult.Outcome);
            Assert.Equal(DeliveryExecutionOutcome.Duplicate, secondResult.Outcome);
            Assert.Equal(1, processed);

            Assert.Equal(2, store.Deliveries.Count);
            Assert.Equal(DeliveryStatus.Succeeded, store.Deliveries[0].Status);
            Assert.Null(store.Deliveries[0].Body);

            Assert.Equal(DeliveryStatus.Duplicate, store.Deliveries[1].Status);
            Assert.Equal(store.Deliveries[0].Id, store.Deliveries[1].OriginalDeliveryId);
            Assert.NotNull(store.Deliveries[1].Body);
            Assert.Equal(1, store.GetDedup(RequestBuilder.DefaultWebhookId, firstResult.Key!.KeyHash)!.DuplicateCount);
        }

        [Fact]
        public async Task SameIdOnDifferentWebhooksProcessesIndependently()
        {
            var store = new InMemoryWebhookDeliveryStore();
            var coordinator = new WebhookDeliveryCoordinator(store, () => BaseTime);
            var options = new DeduplicationOptions("X-GitHub-Delivery", TimeSpan.FromHours(72), TimeSpan.FromMinutes(15));

            Guid webhookA = Guid.NewGuid();
            Guid webhookB = Guid.NewGuid();
            int processed = 0;

            WebhookAuthContext request = RequestBuilder.Post()
                .WithHeader("X-GitHub-Delivery", "same-guid")
                .WithBody("{}")
                .ReceivedAt(BaseTime)
                .Build();

            DeliveryExecutionResult resultA = await RunAsync(coordinator, request, options, () =>
            {
                processed++;
                return Task.CompletedTask;
            }, webhookId: webhookA);

            DeliveryExecutionResult resultB = await RunAsync(coordinator, request, options, () =>
            {
                processed++;
                return Task.CompletedTask;
            }, webhookId: webhookB);

            Assert.Equal(DeliveryExecutionOutcome.Succeeded, resultA.Outcome);
            Assert.Equal(DeliveryExecutionOutcome.Succeeded, resultB.Outcome);
            Assert.Equal(2, processed);
        }

        [Fact]
        public async Task SameIdAfterWindowExpiryProcessesAsNewDelivery()
        {
            var store = new InMemoryWebhookDeliveryStore();
            DateTimeOffset clock = BaseTime;
            var coordinator = new WebhookDeliveryCoordinator(store, () => clock);
            var options = new DeduplicationOptions("X-Id", TimeSpan.FromHours(2), TimeSpan.FromMinutes(15));

            int processed = 0;
            WebhookAuthContext req1 = RequestBuilder.Post().WithHeader("X-Id", "evt-1").WithBody("{}").ReceivedAt(clock).Build();
            DeliveryExecutionResult res1 = await RunAsync(coordinator, req1, options, () =>
            {
                processed++;
                return Task.CompletedTask;
            });

            clock = BaseTime.AddHours(2).AddSeconds(1);
            WebhookAuthContext req2 = RequestBuilder.Post().WithHeader("X-Id", "evt-1").WithBody("{}").ReceivedAt(clock).Build();
            DeliveryExecutionResult res2 = await RunAsync(coordinator, req2, options, () =>
            {
                processed++;
                return Task.CompletedTask;
            });

            Assert.Equal(DeliveryExecutionOutcome.Succeeded, res1.Outcome);
            Assert.Equal(DeliveryExecutionOutcome.Succeeded, res2.Outcome);
            Assert.Equal(2, processed);
            Assert.Equal(2, store.Deliveries.Count);
            Assert.All(store.Deliveries, row => Assert.Equal(DeliveryStatus.Succeeded, row.Status));
        }

        [Fact]
        public async Task BodyHashFallbackMarksSuspectedDuplicateAndPreservesBodyForManualOverride()
        {
            var store = new InMemoryWebhookDeliveryStore();
            DateTimeOffset clock = BaseTime;
            var coordinator = new WebhookDeliveryCoordinator(store, () => clock);
            var options = new DeduplicationOptions(null, TimeSpan.FromHours(72), TimeSpan.FromMinutes(15));

            int processed = 0;
            WebhookAuthContext first = RequestBuilder.Post().WithBody("{\"ping\":1}").ReceivedAt(clock).Build();
            DeliveryExecutionResult firstResult = await RunAsync(coordinator, first, options, () =>
            {
                processed++;
                return Task.CompletedTask;
            });

            clock = BaseTime.AddMinutes(5);
            WebhookAuthContext second = RequestBuilder.Post().WithBody("{\"ping\":1}").ReceivedAt(clock).Build();
            DeliveryExecutionResult secondResult = await RunAsync(coordinator, second, options, () =>
            {
                processed++;
                return Task.CompletedTask;
            });

            Assert.Equal(DeliveryExecutionOutcome.Succeeded, firstResult.Outcome);
            Assert.Equal(DeliveryExecutionOutcome.SuspectedDuplicate, secondResult.Outcome);
            Assert.Equal(1, processed);

            Assert.Equal(2, store.Deliveries.Count);
            Assert.Equal(DeliveryStatus.SuspectedDuplicate, store.Deliveries[1].Status);
            Assert.Equal(DeduplicationKeySource.BodyHash, store.Deliveries[1].Source);
            Assert.Equal(store.Deliveries[0].Id, store.Deliveries[1].OriginalDeliveryId);
            Assert.NotNull(store.Deliveries[1].Body);
        }

        [Fact]
        public async Task BodyHashFallbackAllowsIdenticalPayloadAfterShortWindowExpires()
        {
            var store = new InMemoryWebhookDeliveryStore();
            DateTimeOffset clock = BaseTime;
            var coordinator = new WebhookDeliveryCoordinator(store, () => clock);
            var options = new DeduplicationOptions(null, TimeSpan.FromHours(72), TimeSpan.FromMinutes(15));

            int processed = 0;
            await RunAsync(coordinator, RequestBuilder.Post().WithBody("{\"status\":\"open\"}").ReceivedAt(clock).Build(), options, () =>
            {
                processed++;
                return Task.CompletedTask;
            });

            clock = BaseTime.AddMinutes(16);
            DeliveryExecutionResult afterWindow = await RunAsync(
                coordinator,
                RequestBuilder.Post().WithBody("{\"status\":\"open\"}").ReceivedAt(clock).Build(),
                options,
                () =>
                {
                    processed++;
                    return Task.CompletedTask;
                });

            Assert.Equal(DeliveryExecutionOutcome.Succeeded, afterWindow.Outcome);
            Assert.Equal(2, processed);
        }

        [Fact]
        public async Task ConfiguredHeaderMissingFallsBackToBodyHashAndTagsKeySource()
        {
            var store = new InMemoryWebhookDeliveryStore();
            DateTimeOffset clock = BaseTime;
            var coordinator = new WebhookDeliveryCoordinator(store, () => clock);
            var options = new DeduplicationOptions("X-Shopify-Webhook-Id", TimeSpan.FromHours(72), TimeSpan.FromMinutes(15));

            await RunAsync(
                coordinator,
                RequestBuilder.Post().WithBody("{\"order\":7}").ReceivedAt(clock).Build(),
                options,
                () => Task.CompletedTask);

            clock = BaseTime.AddMinutes(2);
            DeliveryExecutionResult second = await RunAsync(
                coordinator,
                RequestBuilder.Post().WithBody("{\"order\":7}").ReceivedAt(clock).Build(),
                options,
                () => Task.CompletedTask);

            Assert.Equal(DeliveryExecutionOutcome.SuspectedDuplicate, second.Outcome);
            Assert.Equal(DeduplicationKeySource.BodyHashHeaderMissing, store.Deliveries[0].Source);
            Assert.Equal(DeduplicationKeySource.BodyHashHeaderMissing, store.Deliveries[1].Source);
        }

        [Fact]
        public async Task HandlerKeyOverrideDeduplicatesStripeLikeBodyMutationsAsConfirmedDuplicate()
        {
            var store = new InMemoryWebhookDeliveryStore();
            DateTimeOffset clock = BaseTime;
            var coordinator = new WebhookDeliveryCoordinator(store, () => clock);
            var options = new DeduplicationOptions(null, TimeSpan.FromHours(72), TimeSpan.FromMinutes(15));

            int processed = 0;
            WebhookAuthContext attempt1 = RequestBuilder.Post()
                .WithBody("{\"id\":\"evt_1\",\"pending_webhooks\":2}")
                .ReceivedAt(clock)
                .Build();
            WebhookAuthContext attempt2 = RequestBuilder.Post()
                .WithBody("{\"id\":\"evt_1\",\"pending_webhooks\":1}")
                .ReceivedAt(clock.AddMinutes(1))
                .Build();

            DeliveryExecutionResult res1 = await RunAsync(coordinator, attempt1, options, () =>
            {
                processed++;
                return Task.CompletedTask;
            }, resolveHandlerKey: () => "evt_1");

            DeliveryExecutionResult res2 = await RunAsync(coordinator, attempt2, options, () =>
            {
                processed++;
                return Task.CompletedTask;
            }, resolveHandlerKey: () => "evt_1");

            Assert.Equal(DeliveryExecutionOutcome.Succeeded, res1.Outcome);
            Assert.Equal(DeliveryExecutionOutcome.Duplicate, res2.Outcome);
            Assert.Equal(1, processed);
            Assert.Equal(DeduplicationKeySource.Handler, store.Deliveries[1].Source);
        }

        [Fact]
        public async Task RepeatedFailedSenderRetriesUpdateOnePendingRowInsteadOfPilingUp()
        {
            var store = new InMemoryWebhookDeliveryStore();
            DateTimeOffset clock = BaseTime;
            var coordinator = new WebhookDeliveryCoordinator(store, () => clock);
            var options = new DeduplicationOptions("X-Shopify-Webhook-Id", TimeSpan.FromHours(72), TimeSpan.FromMinutes(15));

            for (int attempt = 1; attempt <= 5; attempt++)
            {
                clock = BaseTime.AddMinutes(attempt);
                WebhookAuthContext req = RequestBuilder.Post()
                    .WithHeader("X-Shopify-Webhook-Id", "wh-flaky")
                    .WithBody("{\"order\":5}")
                    .ReceivedAt(clock)
                    .Build();

                int currentAttempt = attempt;
                DeliveryExecutionResult res = await RunAsync(
                    coordinator,
                    req,
                    options,
                    () => throw new InvalidOperationException("Failure #" + currentAttempt),
                    traceId: "trace-" + attempt);

                Assert.Equal(DeliveryExecutionOutcome.Failed, res.Outcome);
            }

            Assert.Single(store.Deliveries);
            Assert.Equal(DeliveryStatus.Pending, store.Deliveries[0].Status);
            Assert.Equal(5, store.Deliveries[0].AttemptCount);
            Assert.Equal("Failure #5", store.Deliveries[0].FailureMessage);
            Assert.Equal("trace-5", store.Deliveries[0].TraceIdentifier);
        }

        [Fact]
        public async Task SucceedingSenderRetryClearsTheExistingPendingRowAndBlocksFurtherRetries()
        {
            var store = new InMemoryWebhookDeliveryStore();
            DateTimeOffset clock = BaseTime;
            var coordinator = new WebhookDeliveryCoordinator(store, () => clock);
            var options = new DeduplicationOptions("X-Shopify-Webhook-Id", TimeSpan.FromHours(72), TimeSpan.FromMinutes(15));

            int processed = 0;
            WebhookAuthContext attempt1 = RequestBuilder.Post()
                .WithHeader("X-Shopify-Webhook-Id", "wh-recover")
                .WithBody("{\"order\":9}")
                .ReceivedAt(clock)
                .Build();

            DeliveryExecutionResult failed = await RunAsync(coordinator, attempt1, options, () =>
            {
                processed++;
                throw new InvalidOperationException("Temporary SQL lock");
            });

            clock = BaseTime.AddSeconds(10);
            WebhookAuthContext attempt2 = RequestBuilder.Post()
                .WithHeader("X-Shopify-Webhook-Id", "wh-recover")
                .WithBody("{\"order\":9}")
                .ReceivedAt(clock)
                .Build();

            DeliveryExecutionResult recovered = await RunAsync(coordinator, attempt2, options, () =>
            {
                processed++;
                return Task.CompletedTask;
            });

            clock = BaseTime.AddMinutes(2);
            WebhookAuthContext attempt3 = RequestBuilder.Post()
                .WithHeader("X-Shopify-Webhook-Id", "wh-recover")
                .WithBody("{\"order\":9}")
                .ReceivedAt(clock)
                .Build();

            DeliveryExecutionResult duplicate = await RunAsync(coordinator, attempt3, options, () =>
            {
                processed++;
                return Task.CompletedTask;
            });

            Assert.Equal(DeliveryExecutionOutcome.Failed, failed.Outcome);
            Assert.Equal(DeliveryExecutionOutcome.Succeeded, recovered.Outcome);
            Assert.Equal(DeliveryExecutionOutcome.Duplicate, duplicate.Outcome);
            Assert.Equal(2, processed);

            Assert.Equal(2, store.Deliveries.Count);
            Assert.Equal(DeliveryStatus.Succeeded, store.Deliveries[0].Status);
            Assert.Equal(2, store.Deliveries[0].AttemptCount);
            Assert.Null(store.Deliveries[0].FailureMessage);
            Assert.Equal(DeliveryStatus.Duplicate, store.Deliveries[1].Status);
            Assert.DoesNotContain(store.Deliveries, row => row.Status == DeliveryStatus.Pending);
        }

        [Fact]
        public async Task LateSenderRetryAfterManualReplayIsBlockedAsDuplicate()
        {
            var store = new InMemoryWebhookDeliveryStore();
            DateTimeOffset clock = BaseTime;
            var coordinator = new WebhookDeliveryCoordinator(store, () => clock);
            var options = new DeduplicationOptions("webhook-id", TimeSpan.FromHours(72), TimeSpan.FromMinutes(15));

            WebhookAuthContext attempt1 = RequestBuilder.Post()
                .WithHeader("webhook-id", "msg_manual")
                .WithBody("{}")
                .ReceivedAt(clock)
                .Build();

            await RunAsync(coordinator, attempt1, options, () => throw new InvalidOperationException("Boom"));

            clock = BaseTime.AddMinutes(5);
            store.SimulateManualReplaySucceeded(store.Deliveries[0].Id, clock, options.IdWindow);

            clock = BaseTime.AddMinutes(30);
            int lateCalls = 0;
            WebhookAuthContext lateRetry = RequestBuilder.Post()
                .WithHeader("webhook-id", "msg_manual")
                .WithBody("{}")
                .ReceivedAt(clock)
                .Build();

            DeliveryExecutionResult lateResult = await RunAsync(coordinator, lateRetry, options, () =>
            {
                lateCalls++;
                return Task.CompletedTask;
            });

            Assert.Equal(DeliveryExecutionOutcome.Duplicate, lateResult.Outcome);
            Assert.Equal(0, lateCalls);
        }

        [Fact]
        public async Task DiscardedPendingDeliveryIsNotResurrectedByLateSenderRetry()
        {
            var store = new InMemoryWebhookDeliveryStore();
            DateTimeOffset clock = BaseTime;
            var coordinator = new WebhookDeliveryCoordinator(store, () => clock);
            var options = new DeduplicationOptions("webhook-id", TimeSpan.FromHours(72), TimeSpan.FromMinutes(15));

            await RunAsync(
                coordinator,
                RequestBuilder.Post().WithHeader("webhook-id", "msg_discard").WithBody("{}").ReceivedAt(clock).Build(),
                options,
                () => throw new InvalidOperationException("Bad payload"));

            clock = BaseTime.AddMinutes(5);
            store.SimulateDiscard(store.Deliveries[0].Id, clock, options.IdWindow);

            clock = BaseTime.AddMinutes(20);
            int calls = 0;
            DeliveryExecutionResult lateResult = await RunAsync(
                coordinator,
                RequestBuilder.Post().WithHeader("webhook-id", "msg_discard").WithBody("{}").ReceivedAt(clock).Build(),
                options,
                () =>
                {
                    calls++;
                    return Task.CompletedTask;
                });

            Assert.Equal(DeliveryExecutionOutcome.Duplicate, lateResult.Outcome);
            Assert.Equal(0, calls);
        }

        [Fact]
        public async Task ConcurrentDuplicateWhileInFlightReturnsInProgressAndDoesNotDoubleExecute()
        {
            var store = new InMemoryWebhookDeliveryStore();
            var coordinator = new WebhookDeliveryCoordinator(store, () => BaseTime);
            var options = new DeduplicationOptions("X-Shopify-Webhook-Id", TimeSpan.FromHours(72), TimeSpan.FromMinutes(15));

            var entered = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            int processed = 0;

            WebhookAuthContext req1 = RequestBuilder.Post().WithHeader("X-Shopify-Webhook-Id", "wh-slow").WithBody("{}").ReceivedAt(BaseTime).Build();
            Task<DeliveryExecutionResult> firstTask = RunAsync(coordinator, req1, options, async () =>
            {
                Interlocked.Increment(ref processed);
                entered.SetResult(true);
                await release.Task;
            });

            await entered.Task;

            WebhookAuthContext req2 = RequestBuilder.Post().WithHeader("X-Shopify-Webhook-Id", "wh-slow").WithBody("{}").ReceivedAt(BaseTime.AddSeconds(5)).Build();
            DeliveryExecutionResult concurrentResult = await RunAsync(coordinator, req2, options, () =>
            {
                Interlocked.Increment(ref processed);
                return Task.CompletedTask;
            });

            Assert.Equal(DeliveryExecutionOutcome.InProgress, concurrentResult.Outcome);
            Assert.Equal(1, processed);

            release.SetResult(true);
            DeliveryExecutionResult firstResult = await firstTask;
            Assert.Equal(DeliveryExecutionOutcome.Succeeded, firstResult.Outcome);

            WebhookAuthContext req3 = RequestBuilder.Post().WithHeader("X-Shopify-Webhook-Id", "wh-slow").WithBody("{}").ReceivedAt(BaseTime.AddSeconds(10)).Build();
            DeliveryExecutionResult afterFinish = await RunAsync(coordinator, req3, options, () =>
            {
                Interlocked.Increment(ref processed);
                return Task.CompletedTask;
            });

            Assert.Equal(DeliveryExecutionOutcome.Duplicate, afterFinish.Outcome);
            Assert.Equal(1, processed);
        }

        [Fact]
        public async Task ExpiredLeaseReclaimsStuckClaimAndFencesOutStalledWorker()
        {
            var store = new InMemoryWebhookDeliveryStore();
            DateTimeOffset clock = BaseTime;
            var coordinator = new WebhookDeliveryCoordinator(store, () => clock);
            var options = new DeduplicationOptions(
                "X-Id",
                TimeSpan.FromHours(24),
                TimeSpan.FromMinutes(15),
                processingLease: TimeSpan.FromMinutes(5));

            var worker1Entered = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var worker1Release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

            WebhookAuthContext req1 = RequestBuilder.Post().WithHeader("X-Id", "stuck-1").WithBody("{}").ReceivedAt(clock).Build();
            Task<DeliveryExecutionResult> worker1Task = RunAsync(coordinator, req1, options, async () =>
            {
                worker1Entered.SetResult(true);
                await worker1Release.Task;
                throw new InvalidOperationException("Stale worker failed after lease expired");
            });

            await worker1Entered.Task;

            clock = BaseTime.AddMinutes(6);
            WebhookAuthContext req2 = RequestBuilder.Post().WithHeader("X-Id", "stuck-1").WithBody("{}").ReceivedAt(clock).Build();
            DeliveryExecutionResult worker2Result = await RunAsync(coordinator, req2, options, () => Task.CompletedTask);

            Assert.Equal(DeliveryExecutionOutcome.Succeeded, worker2Result.Outcome);

            // Stale worker wakes up and throws; its obsolete ClaimToken must NOT flip the Succeeded entry back to Pending.
            worker1Release.SetResult(true);
            await worker1Task;

            InMemoryWebhookDeliveryStore.DedupRow dedup = store.GetDedup(RequestBuilder.DefaultWebhookId, worker2Result.Key!.KeyHash)!;
            Assert.Equal(DeliveryStatus.Succeeded, dedup.Status);
            Assert.Equal(DeliveryStatus.Succeeded, store.Deliveries[0].Status);
        }

        [Fact]
        public async Task FiftyConcurrentDeliveriesExecuteProcessAsyncExactlyOnce()
        {
            var store = new InMemoryWebhookDeliveryStore();
            var coordinator = new WebhookDeliveryCoordinator(store, () => BaseTime);
            var options = new DeduplicationOptions("X-Id", TimeSpan.FromHours(72), TimeSpan.FromMinutes(15));

            const int concurrency = 50;
            using var gate = new ManualResetEventSlim(false);
            int executed = 0;

            Task<DeliveryExecutionResult>[] tasks = Enumerable.Range(0, concurrency)
                .Select(index => Task.Run(async () =>
                {
                    gate.Wait();
                    WebhookAuthContext req = RequestBuilder.Post()
                        .WithHeader("X-Id", "storm-1")
                        .WithBody("{\"storm\":true}")
                        .ReceivedAt(BaseTime)
                        .Build();

                    return await RunAsync(coordinator, req, options, async () =>
                    {
                        Interlocked.Increment(ref executed);
                        await Task.Delay(15);
                    }, traceId: "trace-" + index);
                }))
                .ToArray();

            gate.Set();
            DeliveryExecutionResult[] results = await Task.WhenAll(tasks);

            Assert.Equal(1, executed);
            Assert.Equal(1, results.Count(r => r.Outcome == DeliveryExecutionOutcome.Succeeded));
            Assert.Equal(
                concurrency - 1,
                results.Count(r => r.Outcome == DeliveryExecutionOutcome.InProgress || r.Outcome == DeliveryExecutionOutcome.Duplicate));
        }

        [Fact]
        public async Task CancelledFreshRequestReleasesClaimSoImmediateRetrySucceeds()
        {
            var store = new InMemoryWebhookDeliveryStore();
            var coordinator = new WebhookDeliveryCoordinator(store, () => BaseTime);
            var options = new DeduplicationOptions("X-Id", TimeSpan.FromHours(72), TimeSpan.FromMinutes(15));

            using var cts = new CancellationTokenSource();
            WebhookAuthContext req = RequestBuilder.Post().WithHeader("X-Id", "cancel-1").WithBody("{}").ReceivedAt(BaseTime).Build();

            await Assert.ThrowsAsync<OperationCanceledException>(() => coordinator.ExecuteAsync(
                RequestBuilder.DefaultWebhookId,
                req,
                options,
                "TestHandler",
                "trace-1",
                "application/json",
                null,
                token =>
                {
                    cts.Cancel();
                    token.ThrowIfCancellationRequested();
                    return Task.CompletedTask;
                },
                () => 200,
                cts.Token));

            Assert.Empty(store.Deliveries);

            DeliveryExecutionResult retry = await RunAsync(coordinator, req, options, () => Task.CompletedTask);
            Assert.Equal(DeliveryExecutionOutcome.Succeeded, retry.Outcome);
        }

        [Fact]
        public async Task CancelledPendingReclaimRevertsToPendingInsteadOfDeletingRow()
        {
            var store = new InMemoryWebhookDeliveryStore();
            var coordinator = new WebhookDeliveryCoordinator(store, () => BaseTime);
            var options = new DeduplicationOptions("X-Id", TimeSpan.FromHours(72), TimeSpan.FromMinutes(15));

            WebhookAuthContext req = RequestBuilder.Post().WithHeader("X-Id", "cancel-pending").WithBody("{}").ReceivedAt(BaseTime).Build();
            await RunAsync(coordinator, req, options, () => throw new InvalidOperationException("Initial failure"));

            using var cts = new CancellationTokenSource();
            await Assert.ThrowsAsync<OperationCanceledException>(() => coordinator.ExecuteAsync(
                RequestBuilder.DefaultWebhookId,
                req,
                options,
                "TestHandler",
                "trace-2",
                "application/json",
                null,
                token =>
                {
                    cts.Cancel();
                    token.ThrowIfCancellationRequested();
                    return Task.CompletedTask;
                },
                () => 200,
                cts.Token));

            Assert.Single(store.Deliveries);
            Assert.Equal(DeliveryStatus.Pending, store.Deliveries[0].Status);
        }

        [Fact]
        public async Task HandlerReturningHttpErrorStatusReleasesClaimForRetry()
        {
            var store = new InMemoryWebhookDeliveryStore();
            var coordinator = new WebhookDeliveryCoordinator(store, () => BaseTime);
            var options = new DeduplicationOptions("X-Id", TimeSpan.FromHours(72), TimeSpan.FromMinutes(15));

            WebhookAuthContext req = RequestBuilder.Post().WithHeader("X-Id", "err-status").WithBody("{}").ReceivedAt(BaseTime).Build();

            DeliveryExecutionResult errorStatusResult = await coordinator.ExecuteAsync(
                RequestBuilder.DefaultWebhookId,
                req,
                options,
                "TestHandler",
                "trace-1",
                "application/json",
                null,
                _ => Task.CompletedTask,
                () => 503,
                CancellationToken.None);

            Assert.Equal(DeliveryExecutionOutcome.HandlerReturnedError, errorStatusResult.Outcome);
            Assert.Empty(store.Deliveries);

            DeliveryExecutionResult retry = await RunAsync(coordinator, req, options, () => Task.CompletedTask);
            Assert.Equal(DeliveryExecutionOutcome.Succeeded, retry.Outcome);
        }

        [Fact]
        public async Task DeduplicationDisabledRunsEveryRequestAndStillCapturesFailures()
        {
            var store = new InMemoryWebhookDeliveryStore();
            var coordinator = new WebhookDeliveryCoordinator(store, () => BaseTime);
            var disabled = new DeduplicationOptions(null, TimeSpan.Zero, TimeSpan.Zero);

            int processed = 0;
            WebhookAuthContext req = RequestBuilder.Post().WithBody("{\"same\":true}").ReceivedAt(BaseTime).Build();

            DeliveryExecutionResult res1 = await RunAsync(coordinator, req, disabled, () =>
            {
                processed++;
                return Task.CompletedTask;
            });

            DeliveryExecutionResult res2 = await RunAsync(coordinator, req, disabled, () =>
            {
                processed++;
                return Task.CompletedTask;
            });

            DeliveryExecutionResult res3 = await RunAsync(coordinator, req, disabled, () =>
            {
                processed++;
                throw new InvalidOperationException("Unkeyed failure");
            });

            Assert.Equal(DeliveryExecutionOutcome.Succeeded, res1.Outcome);
            Assert.Equal(DeliveryExecutionOutcome.Succeeded, res2.Outcome);
            Assert.Equal(DeliveryExecutionOutcome.Failed, res3.Outcome);
            Assert.Equal(3, processed);
            Assert.Single(store.Deliveries);
            Assert.Equal(DeliveryStatus.Pending, store.Deliveries[0].Status);
        }

        [Fact]
        public async Task HandlerKeyExtractorThrowingCapturesFailureAndSkipsProcessAsync()
        {
            var store = new InMemoryWebhookDeliveryStore();
            var coordinator = new WebhookDeliveryCoordinator(store, () => BaseTime);
            var options = DeduplicationOptions.Default;

            int processed = 0;
            WebhookAuthContext req = RequestBuilder.Post().WithBody("not-json").ReceivedAt(BaseTime).Build();

            DeliveryExecutionResult result = await RunAsync(
                coordinator,
                req,
                options,
                () =>
                {
                    processed++;
                    return Task.CompletedTask;
                },
                resolveHandlerKey: () => throw new FormatException("Malformed JSON"));

            Assert.Equal(DeliveryExecutionOutcome.Failed, result.Outcome);
            Assert.Equal(0, processed);
            Assert.Single(store.Deliveries);
            Assert.Equal("Malformed JSON", store.Deliveries[0].FailureMessage);
        }

        [Fact]
        public async Task StoreFailureOnClaimFailsClosedAndNeverRunsHandler()
        {
            var store = new InMemoryWebhookDeliveryStore
            {
                ThrowOnTryClaim = new InvalidOperationException("SQL unavailable"),
            };
            var coordinator = new WebhookDeliveryCoordinator(store, () => BaseTime);

            int processed = 0;
            WebhookAuthContext req = RequestBuilder.Post().WithBody("{}").ReceivedAt(BaseTime).Build();

            await Assert.ThrowsAsync<InvalidOperationException>(() => RunAsync(coordinator, req, DeduplicationOptions.Default, () =>
            {
                processed++;
                return Task.CompletedTask;
            }));

            Assert.Equal(0, processed);
        }

        [Fact]
        public async Task SecondaryStoreFailuresDoNotMaskDuplicateOrProcessingOutcomes()
        {
            var store = new InMemoryWebhookDeliveryStore();
            var errors = new List<string>();
            var coordinator = new WebhookDeliveryCoordinator(
                store,
                () => BaseTime,
                onStoreError: (operation, _) => errors.Add(operation));
            var options = new DeduplicationOptions("X-Id", TimeSpan.FromHours(24), TimeSpan.FromMinutes(15));

            WebhookAuthContext req = RequestBuilder.Post().WithHeader("X-Id", "resilient-1").WithBody("{}").ReceivedAt(BaseTime).Build();
            await RunAsync(coordinator, req, options, () => Task.CompletedTask);

            store.ThrowOnRecordDuplicate = new InvalidOperationException("Audit insert failed");
            int processed = 0;
            DeliveryExecutionResult duplicate = await RunAsync(coordinator, req, options, () =>
            {
                processed++;
                return Task.CompletedTask;
            });

            Assert.Equal(DeliveryExecutionOutcome.Duplicate, duplicate.Outcome);
            Assert.Equal(0, processed);
            Assert.Contains("recording duplicate delivery", errors);

            store.ThrowOnRecordDuplicate = null;
            store.ThrowOnCompleteSuccess = new InvalidOperationException("Complete update failed");
            WebhookAuthContext req2 = RequestBuilder.Post().WithHeader("X-Id", "resilient-2").WithBody("{}").ReceivedAt(BaseTime).Build();
            DeliveryExecutionResult succeeded = await RunAsync(coordinator, req2, options, () => Task.CompletedTask);

            Assert.Equal(DeliveryExecutionOutcome.Succeeded, succeeded.Outcome);
            Assert.Contains("completing delivery", errors);

            store.ThrowOnCompleteSuccess = null;
            store.ThrowOnReleaseClaim = new InvalidOperationException("Release failed");
            using var cts = new CancellationTokenSource();
            WebhookAuthContext req3 = RequestBuilder.Post().WithHeader("X-Id", "resilient-3").WithBody("{}").ReceivedAt(BaseTime).Build();
            await Assert.ThrowsAsync<OperationCanceledException>(() => coordinator.ExecuteAsync(
                RequestBuilder.DefaultWebhookId,
                req3,
                options,
                "TestHandler",
                "trace-3",
                "application/json",
                null,
                token =>
                {
                    cts.Cancel();
                    token.ThrowIfCancellationRequested();
                    return Task.CompletedTask;
                },
                () => 200,
                cts.Token));

            Assert.Contains("releasing cancelled claim", errors);

            store.ThrowOnReleaseClaim = null;
            store.ThrowOnCompleteFailure = new InvalidOperationException("Retry write failed");
            WebhookAuthContext req4 = RequestBuilder.Post().WithHeader("X-Id", "resilient-4").WithBody("{}").ReceivedAt(BaseTime).Build();
            DeliveryExecutionResult failedNotSaved = await RunAsync(coordinator, req4, options, () => throw new InvalidOperationException("Handler failed"));

            Assert.Equal(DeliveryExecutionOutcome.Failed, failedNotSaved.Outcome);
            Assert.False(failedNotSaved.FailurePersisted);
            Assert.Contains("recording delivery failure", errors);

            store.ThrowOnCompleteFailure = null;
            WebhookAuthContext req5 = RequestBuilder.Post().WithHeader("X-Id", "resilient-5").WithBody("{}").ReceivedAt(BaseTime).Build();
            DeliveryExecutionResult failedSaved = await RunAsync(coordinator, req5, options, () => throw new InvalidOperationException("Handler failed"));

            Assert.Equal(DeliveryExecutionOutcome.Failed, failedSaved.Outcome);
            Assert.True(failedSaved.FailurePersisted);
        }

        [Fact]
        public async Task DiscardingSuspectedDuplicateLeavesOriginalDedupEntryIntact()
        {
            var store = new InMemoryWebhookDeliveryStore();
            DateTimeOffset clock = BaseTime;
            var coordinator = new WebhookDeliveryCoordinator(store, () => clock);
            var options = new DeduplicationOptions(null, TimeSpan.FromHours(72), TimeSpan.FromMinutes(15));

            await RunAsync(coordinator, RequestBuilder.Post().WithBody("{\"ping\":1}").ReceivedAt(clock).Build(), options, () => Task.CompletedTask);

            clock = BaseTime.AddMinutes(2);
            DeliveryExecutionResult second = await RunAsync(
                coordinator,
                RequestBuilder.Post().WithBody("{\"ping\":1}").ReceivedAt(clock).Build(),
                options,
                () => Task.CompletedTask);

            Assert.Equal(DeliveryExecutionOutcome.SuspectedDuplicate, second.Outcome);
            store.SimulateDiscard(store.Deliveries[1].Id, clock.AddMinutes(1), options.BodyHashWindow);

            clock = BaseTime.AddMinutes(5);
            int processed = 0;
            DeliveryExecutionResult third = await RunAsync(
                coordinator,
                RequestBuilder.Post().WithBody("{\"ping\":1}").ReceivedAt(clock).Build(),
                options,
                () =>
                {
                    processed++;
                    return Task.CompletedTask;
                });

            Assert.Equal(DeliveryExecutionOutcome.SuspectedDuplicate, third.Outcome);
            Assert.Equal(0, processed);
            Assert.Equal(DeliveryStatus.Succeeded, store.GetDedup(RequestBuilder.DefaultWebhookId, third.Key!.KeyHash)!.Status);
        }

        [Fact]
        public async Task DiscardedBodyHashDeliveryParksSubsequentIdenticalPayloadAsSuspectedDuplicate()
        {
            var store = new InMemoryWebhookDeliveryStore();
            DateTimeOffset clock = BaseTime;
            var coordinator = new WebhookDeliveryCoordinator(store, () => clock);
            var options = new DeduplicationOptions(null, TimeSpan.FromHours(72), TimeSpan.FromMinutes(15));

            await RunAsync(
                coordinator,
                RequestBuilder.Post().WithBody("{\"toggle\":true}").ReceivedAt(clock).Build(),
                options,
                () => throw new InvalidOperationException("Temporary error"));

            clock = BaseTime.AddMinutes(2);
            store.SimulateDiscard(store.Deliveries[0].Id, clock, options.BodyHashWindow);

            clock = BaseTime.AddMinutes(5);
            DeliveryExecutionResult second = await RunAsync(
                coordinator,
                RequestBuilder.Post().WithBody("{\"toggle\":true}").ReceivedAt(clock).Build(),
                options,
                () => Task.CompletedTask);

            Assert.Equal(DeliveryExecutionOutcome.SuspectedDuplicate, second.Outcome);
            Assert.Equal(DeliveryStatus.SuspectedDuplicate, store.Deliveries[1].Status);
            Assert.NotNull(store.Deliveries[1].Body);
        }

        [Fact]
        public async Task StaleWorkerSucceedingAfterLeaseReclaimCannotOverwriteNewerFailureState()
        {
            var store = new InMemoryWebhookDeliveryStore();
            DateTimeOffset clock = BaseTime;
            var coordinator = new WebhookDeliveryCoordinator(store, () => clock);
            var options = new DeduplicationOptions(
                "X-Id",
                TimeSpan.FromHours(24),
                TimeSpan.FromMinutes(15),
                processingLease: TimeSpan.FromMinutes(5));

            var worker1Entered = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var worker1Release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

            WebhookAuthContext req1 = RequestBuilder.Post().WithHeader("X-Id", "stale-success").WithBody("{}").ReceivedAt(clock).Build();
            Task<DeliveryExecutionResult> worker1Task = RunAsync(coordinator, req1, options, async () =>
            {
                worker1Entered.SetResult(true);
                await worker1Release.Task;
            });

            await worker1Entered.Task;

            clock = BaseTime.AddMinutes(6);
            WebhookAuthContext req2 = RequestBuilder.Post().WithHeader("X-Id", "stale-success").WithBody("{}").ReceivedAt(clock).Build();
            DeliveryExecutionResult worker2Result = await RunAsync(
                coordinator,
                req2,
                options,
                () => throw new InvalidOperationException("Worker 2 failed"));

            Assert.Equal(DeliveryExecutionOutcome.Failed, worker2Result.Outcome);

            worker1Release.SetResult(true);
            await worker1Task;

            InMemoryWebhookDeliveryStore.DedupRow dedup = store.GetDedup(RequestBuilder.DefaultWebhookId, worker2Result.Key!.KeyHash)!;
            Assert.Equal(DeliveryStatus.Pending, dedup.Status);
            Assert.Equal(DeliveryStatus.Pending, store.Deliveries[0].Status);
        }

        private static Task<DeliveryExecutionResult> RunAsync(
            WebhookDeliveryCoordinator coordinator,
            WebhookAuthContext authContext,
            DeduplicationOptions options,
            Func<Task> processAsync,
            Guid? webhookId = null,
            string traceId = "trace-1",
            Func<string?>? resolveHandlerKey = null)
        {
            return coordinator.ExecuteAsync(
                webhookId ?? RequestBuilder.DefaultWebhookId,
                authContext,
                options,
                "TestHandler",
                traceId,
                "application/json",
                resolveHandlerKey,
                _ => processAsync(),
                () => 200,
                CancellationToken.None);
        }
    }
}
