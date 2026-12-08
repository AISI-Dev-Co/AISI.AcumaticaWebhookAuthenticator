# Webhook sender redelivery identifiers

Research for designing automatic de-duplication. Every claim below is backed by a quote from the sender's own documentation (or source code, for WooCommerce). If the fetched sources do not say something, it is marked **NOT STATED**. Where I have drawn a conclusion from what the quotes say, it is labelled *Inference*. Treat it as reasoning, not documented fact.

- Retrieved: 2026-12-08 (pages fetched directly with `curl` and converted to text)
- WooCommerce source pinned at `woocommerce/woocommerce@7dfde293e7cc61307ccc1003ce807bddea10d4d8` (`trunk` on the retrieval date)
- Standard Webhooks spec pinned at `standard-webhooks/standard-webhooks@d897a9ffdcbb694d8b7fcfbbe18aba43fe0dbddf` (`main` on the retrieval date)

## Summary table

| Sender | Identifiers | Stable on auto-retry | Stable on manual redelivery | Body identical | Same event, different IDs possible? | Recommended dedupe key | Retry policy | Confidence |
|---|---|---|---|---|---|---|---|---|
| **GitHub** | `X-GitHub-Delivery` (GUID, documented as identifying the event), `X-GitHub-Hook-ID` (the webhook), `X-GitHub-Event`, `X-GitHub-Hook-Installation-Target-ID/-Type`; REST delivery records have a numeric `id` per attempt plus `guid` and `redelivery` | N/A: there are **no automatic retries** | **Yes**: "the X-GitHub-Delivery header will be the same as in the original delivery" | NOT STATED | NOT STATED (for example, one event sent to several hooks). Separately, cross-repository issue relationships send "one delivery for each repository" | `X-GitHub-Delivery` (GitHub's suggestion is for replay protection) | None automatic. Manual or API redelivery within 3 days. Failure = no 2xx within 10 s | High for what is stated |
| **Shopify** | `X-Shopify-Webhook-Id` (per delivery), `X-Shopify-Event-Id` (per merchant action, shared across subscriptions), `X-Shopify-Triggered-At`, `X-Shopify-Topic`, `X-Shopify-Shop-Domain`, `X-Shopify-Name` | Implied but not explicitly stated (docs list retries among the causes of duplicates, and say to dedupe on `X-Shopify-Webhook-Id`) | NOT STATED (no manual redelivery feature in the fetched pages) | NOT STATED | **Yes**: one delivery per subscription, "Each has a different X-Shopify-Webhook-Id but shares the same X-Shopify-Event-Id" | `X-Shopify-Webhook-Id` for individual deliveries. `X-Shopify-Event-Id` to correlate deliveries from the same merchant action | 8 retries over 4 hours with increasing intervals. 1 s connect timeout, 5 s overall timeout. Anything outside 2xx (including 3xx) is a failure | High for headers and policy; medium for retry stability |
| **Stripe** | Event `id` (`evt_…`) in the body. `Stripe-Signature` contains a timestamp and signature | Event id: implied (dedupe by event id is the documented remedy). The signature **timestamp and signature change on every retry** | Event id: implied (resend is keyed by `<event_id>`). Timestamp/signature presumably regenerated, but NOT STATED for manual resends specifically | NOT STATED. The Event object includes a mutable `pending_webhooks` count, so byte-identity should not be assumed (*Inference*) | **Yes**: "In some cases, two separate Event objects are generated and sent" | Event `id`. For duplicated Event objects: `data.object.id` + `type` | Live mode: up to 3 days, exponential backoff. Sandbox: 3 retries over a few hours. 3xx/4xx/5xx/timeout/TLS/connect errors are failures. Timeout length NOT STATED | High |
| **WooCommerce** (core, trunk) | `X-WC-Webhook-ID` (the webhook config), `X-WC-Webhook-Delivery-ID` (random per send), `X-WC-Webhook-Topic/Resource/Event/Source`. No event identifier | N/A: **no automatic retry** in core code. Failures only increment a counter and eventually disable the webhook | N/A: no manual redelivery found in the fetched docs or source | **No**: the payload is rebuilt from current resource state on every send (*Inference from code*) | **Yes**: every send gets a fresh random delivery ID. Multiple triggers for the same resource can be collapsed into one send | NOT STATED by WooCommerce. No sender-side event ID exists | No retries. Disabled after repeated consecutive failures (docs: 5; code: filterable threshold, see section). HTTP timeout 60 s. Code counts 200–302 as success | High (read from source) |
| **Svix** | `svix-id` / `webhook-id` (`msg_…`, per message). `svix-timestamp` / `webhook-timestamp` (per attempt). Sender-side `eventId` (unique per Application, used for sender idempotency) | **Yes** ("reused across retries of the same message") | **Yes** ("will be the same when the same webhook is being resent") | NOT STATED | NOT STATED whether one message fanned out to several endpoints shares an ID (*Inference*: yes, because the ID is per message) | `webhook-id` / `svix-id` | Immediately, 5 s, 5 min, 30 min, 2 h, 5 h, 10 h, 10 h (≈27 h 35 min). Non-2xx (including 3xx) is a failure. 30 s timeout | High |
| **Standard Webhooks** (spec) | `webhook-id` (per event, stable), `webhook-timestamp` (per attempt), `webhook-signature` | **Yes** (spec text: "remains the same no matter how many times a webhook that has failed is retried") | Not addressed separately. Manual replay is only recommended | NOT STATED. The spec requires the payload sent to equal the payload signed | NOT STATED | `webhook-id` | Recommendation only: multi-day exponential backoff with jitter (example spans about 75 h). 15–30 s timeout recommended | High (spec text) |
| BigCommerce | — | — | — | — | — | — | — | **Not fetched** (proxy 403) |
| Xero | — | — | — | — | — | — | — | **Not fetched** (proxy 403) |
| QuickBooks Online | — | — | — | — | — | — | — | **Not fetched** (proxy 403) |

### Cross-cutting takeaways (*Inference*, for the library design)

1. **No single header works for all senders.** The dedupe key has to be configured per sender: GitHub `X-GitHub-Delivery`, Shopify `X-Shopify-Webhook-Id`, Svix/Standard `webhook-id`, Stripe body `id`.
2. **Do not dedupe on body hash or signature header.** Stripe and Standard Webhooks change the timestamp and signature on each attempt. WooCommerce rebuilds the body on each send.
3. **WooCommerce cannot be de-duplicated by delivery ID.** `X-WC-Webhook-Delivery-ID` is random for every send, and core never retries, so there is nothing stable to key on. Dedupe would need a business key (for example, resource id plus `date_modified`).
4. **"Event" and "delivery" are separate concepts at Shopify and Stripe.** Shopify sends one delivery per subscription for the same action. Stripe can create two separate Event objects for the same occurrence. A dedupe layer keyed only on the delivery ID will let both through. That is correct per-delivery behaviour, but it is not exactly-once per business event.
5. **Retention window.** Choose the dedupe window to cover the longest redelivery horizon: Stripe 3 days automatic and up to 30 days via CLI resend; GitHub manual redelivery up to 3 days; Svix about 27.5 h automatic plus manual resend at any time; Shopify 4 h.

---

## GitHub

Sources:
- https://docs.github.com/en/webhooks/webhook-events-and-payloads
- https://docs.github.com/en/webhooks/testing-and-troubleshooting-webhooks/redelivering-webhooks
- https://docs.github.com/en/webhooks/using-webhooks/handling-failed-webhook-deliveries
- https://docs.github.com/en/webhooks/using-webhooks/best-practices-for-using-webhooks
- https://docs.github.com/en/rest/repos/webhooks (delivery records)
- https://docs.github.com/en/webhooks/testing-and-troubleshooting-webhooks/troubleshooting-webhooks

### 1. Identifiers
From *webhook-events-and-payloads*, "Delivery headers":
> X-GitHub-Hook-ID: The unique identifier of the webhook.
>
> X-GitHub-Event: The name of the event that triggered the delivery.
>
> X-GitHub-Delivery: A globally unique identifier (GUID) to identify the event.
>
> X-Hub-Signature-256: This header is sent if the webhook is configured with a secret. This is the HMAC hex digest of the request body, and is generated using the SHA-256 hash function and the secret as the HMAC key.
>
> X-GitHub-Hook-Installation-Target-Type: The type of resource where the webhook was created.
>
> X-GitHub-Hook-Installation-Target-ID: The unique identifier of the resource where the webhook was created.

The REST API *List deliveries for a repository webhook* example response shows two delivery records with the **same `guid` and different numeric `id`s**, the second with `"redelivery": true`:
> `"id": 12345678, "guid": "0b989ba4-242f-11e5-81e1-c7b6966d2516", ... "redelivery": false`
>
> `"id": 123456789, "guid": "0b989ba4-242f-11e5-81e1-c7b6966d2516", ... "redelivery": true`

The single-delivery example shows that the recorded request header `X-GitHub-Delivery` equals `guid`:
> `"guid": "0b989ba4-242f-11e5-81e1-c7b6966d2516"` … `"X-GitHub-Delivery": "0b989ba4-242f-11e5-81e1-c7b6966d2516"`

So: `X-GitHub-Delivery`/`guid` identifies the event delivery (stable). The REST `id` identifies a delivery attempt record and is **not** sent as a header (*Inference*: it does not appear in the documented header list). `X-GitHub-Hook-ID` identifies the subscription.

### 2. Stability
- (a) Automatic retries: **do not exist**. *handling-failed-webhook-deliveries*: "GitHub does not automatically redeliver failed deliveries."
- (b) Manual redelivery: *best-practices*: "If you request a redelivery, the X-GitHub-Delivery header will be the same as in the original delivery."
- Whether `X-GitHub-Hook-ID` and the installation-target headers stay the same: NOT STATED. *Inference*: the redelivery goes to the same hook.

### 3. Body and other headers
Body byte-identical on redelivery: **NOT STATED**. Whether any other header changes: **NOT STATED**. (The `User-Agent` value, e.g. `GitHub-Hookshot/b8c71d8`, carries a build hash. Whether it can differ between the original and a redelivery is NOT STATED.)

### 4. Same event, different IDs
- Whether one event fanned out to several webhooks (repository, organisation and App hooks) shares one `X-GitHub-Delivery`: **NOT STATED**.
- *webhook-events-and-payloads* (issue relationships): "For relationships between issues in different repositories, GitHub sends one delivery for each repository."
- Recommendation, from *best-practices*: "To protect against replay attacks, you can use the X-GitHub-Delivery header to ensure that each delivery is unique per event."

### 5. Retry policy
- None automatic (quoted above). Manual: "You can redeliver webhook deliveries that occurred in the past 3 days."
- Failure and timeout, from *best-practices*: "Your server should respond with a 2XX response within 10 seconds of receiving a webhook delivery. If your server takes longer than that to respond, then GitHub terminates the connection and considers the delivery a failure."
- REST filter definition: "A status of failure returns deliveries with a status_code in the 400-599 range (inclusive)." (This describes the API filter, not retry behaviour.)

### 6. Can different events share an ID?
**NOT STATED** beyond "globally unique identifier (GUID)".

---

## Shopify

Sources:
- https://shopify.dev/docs/apps/build/webhooks/ignore-duplicates. **Redirects** to https://shopify.dev/docs/apps/build/webhooks/verify-deliveries
- https://shopify.dev/docs/apps/build/webhooks/subscribe/https. **Also redirects** to the same `verify-deliveries` page (byte-identical download)
- https://shopify.dev/docs/apps/build/webhooks/troubleshooting-webhooks
- https://shopify.dev/docs/apps/build/webhooks/delivery-structure (linked from the above)
- https://shopify.dev/docs/apps/build/webhooks/troubleshoot (linked from the above)

### 1. Identifiers
*delivery-structure*, "Headers":
> X-Shopify-Webhook-Id — A unique composite key per delivery. Use to identify and deduplicate individual deliveries.
>
> X-Shopify-Triggered-At — Timestamp of when Shopify triggered the delivery.
>
> X-Shopify-Event-Id — A unique ID shared across all deliveries produced by the same merchant action.
>
> X-Shopify-Name (optional) — Developer-supplied subscription name, set via the name field in your subscription.

Plus `X-Shopify-Topic`, `X-Shopify-Hmac-Sha256`, `X-Shopify-Shop-Domain` and `X-Shopify-API-Version`.

### 2. Stability
- (a) Automatic retries: no sentence explicitly says "the Webhook-Id is the same on retry". *verify-deliveries* does say: "your app might receive the same webhook more than once, for example after a network timeout or a retry. … If your processing isn't idempotent, use the X-Shopify-Webhook-Id header to detect and skip duplicates". *Inference*: this advice only works if the ID is stable across retries, so stability is strongly implied but **not explicitly stated**.
- `X-Shopify-Triggered-At` on retry ("when Shopify triggered the delivery"): whether it changes per attempt is **NOT STATED**.
- (b) Manual redelivery: **NOT STATED**. No manual resend feature appears in the fetched pages.

### 3. Body and other headers
**NOT STATED** for retries. Related point on deliberate *suppression*, from *delivery-structure*:
> Shopify debounces deliveries with identical payloads that arrive within a short time window, dropping the later one.

(This applies when `include_fields` shrinks the payload.)

### 4. Same event, different IDs
**Yes.** *verify-deliveries*:
> If you have more than one subscription for the same topic, you'll receive a separate delivery per subscription. Each has a different X-Shopify-Webhook-Id but shares the same X-Shopify-Event-Id. Use X-Shopify-Webhook-Id to deduplicate individual deliveries. Use X-Shopify-Event-Id to correlate deliveries that originated from the same merchant action.

Recommended dedupe steps:
> Extract X-Shopify-Webhook-Id from the request headers. Check your persistent store for that ID. If it exists, skip processing and return a success response. If it's new, process the delivery and save the ID.

### 5. Retry policy
*verify-deliveries*:
> Any response outside the 200 range, including 3XX codes, is treated as an error. Shopify has a one-second connection timeout and a five-second timeout for the entire request.
>
> If Shopify receives no response or an error, it retries 8 times over the next 4 hours. After 8 consecutive failures, the subscription is automatically deleted if it was configured using the Admin API.

*troubleshoot*: "Each time a delivery fails, the interval before the next retry increases."

### 6. Can different events share an ID?
**NOT STATED**. `X-Shopify-Event-Id` is shared by design across subscriptions for one merchant action.

---

## Stripe

Sources:
- https://docs.stripe.com/webhooks
- https://docs.stripe.com/webhooks/process-undelivered-events
- https://docs.stripe.com/api/events/object (for `pending_webhooks`)

### 1. Identifiers
The Event object's `id` ("Unique identifier for the object.") is in the body. The `Stripe-Signature` header carries a timestamp and signature. No delivery-attempt ID header is documented in the fetched pages: **NOT STATED**.

### 2. Stability
- Event id on automatic retry and manual resend: **implied, not stated in those exact words**. *webhooks*: "Track event IDs to identify duplicate deliveries instead." Manual resend is addressed by event id: "run the stripe events resend <event_id> --webhook-endpoint=<endpoint_id>". *process-undelivered-events*: "Verify the webhook signature before checking whether you’ve already processed the event. If you have, skip it and return a 200 response to stop further retries." *Inference*: the event id is stable across both.
- Timestamp and signature **change** on retry. *webhooks*:
  > Stripe generates the timestamp and signature each time we send an event to your endpoint. If Stripe retries an event (for example, your endpoint previously replied with a non-2xx status code), then we generate a new signature and timestamp for the new delivery attempt.

### 3. Body and other headers
Byte-identical body: **NOT STATED**. The Event object includes `pending_webhooks`: "Number of webhooks that haven’t been successfully delivered (for example, to return a 20x response)." Whether its value in the delivered body is refreshed per attempt is **NOT STATED**. *Inference*: do not rely on body hashes. Also: "You can’t change Event objects after creation."

### 4. Same event, different IDs
**Yes.** *webhooks* and *process-undelivered-events*:
> Webhook endpoints might occasionally receive the same event more than once. You can guard against duplicated event receipts by logging the event IDs you’ve processed, and then not processing already-logged events.
>
> In some cases, two separate Event objects are generated and sent. To identify these duplicates, use the ID of the object in data.object along with the event.type.

Also: "distinct events can share a timestamp. Don’t use created to determine event order or whether you’ve already processed an event."

Manual resends run alongside automatic retries: "Manually resending an event that failed to reach a webhook endpoint doesn’t cancel Stripe’s automatic retry behavior, even if it results in a 2xx status code." The *process-undelivered-events* page adds: "Stripe’s automatic retries might deliver some events while your script is running."

### 5. Retry policy
> Stripe attempts to deliver events to your destination for up to three days with an exponential back off in live mode. … We retry event deliveries created in a sandbox three times over the course of a few hours.
>
> In the Stripe Dashboard, click Resend … This works for up to 15 days after the event creation. With the Stripe CLI … This works for up to 30 days after the event creation.

Failures listed in the status table: unable to connect, "(302) ERR (or other 3xx status) … We consider redirect responses to webhook requests as failures", 4xx, 5xx, TLS error, and "(Timed out) ERR — The destination server took too long to respond". Timeout duration: **NOT STATED**. Signature tolerance: "Our libraries have a default tolerance of 5 minutes".

### 6. Can different events share an ID?
**NOT STATED**. `id` is described as "Unique identifier for the object."

---

## WooCommerce (core)

Sources:
- https://woocommerce.github.io/woocommerce-rest-api-docs/#webhooks ("Delivery/payload")
- https://github.com/woocommerce/woocommerce/blob/7dfde293e7cc61307ccc1003ce807bddea10d4d8/plugins/woocommerce/includes/class-wc-webhook.php
- https://github.com/woocommerce/woocommerce/blob/7dfde293e7cc61307ccc1003ce807bddea10d4d8/plugins/woocommerce/includes/wc-webhook-functions.php
- https://github.com/woocommerce/woocommerce/blob/7dfde293e7cc61307ccc1003ce807bddea10d4d8/plugins/woocommerce/includes/wc-core-functions.php (`wc_rand_hash`)

> ⚠ The REST API docs are **out of date** compared with the source (see below). The source is authoritative for current behaviour, but older WooCommerce installs in the field may behave differently. Versions were not compared.

### 1. Identifiers
REST docs:
> X-WC-Webhook-ID - webhook's post ID.
>
> X-WC-Webhook-Delivery-ID - delivery log ID (a comment).

Source, `class-wc-webhook.php` `deliver_request()`:
```php
$delivery_id = $this->get_new_delivery_id();
...
$http_args['headers']['X-WC-Webhook-ID']          = $this->get_id();
$http_args['headers']['X-WC-Webhook-Delivery-ID'] = $delivery_id;
```
```php
/**
 * Generate a new unique delivery ID for inclusion in the webhook request.
 * It is 32 random hex characters, so deliveries sent in the same second get different IDs.
 */
public function get_new_delivery_id() {
    return wc_rand_hash( '', 32 );
}
```
`wc_rand_hash` (in `wc-core-functions.php`) uses `bin2hex( random_bytes( 20 ) )`, with fallbacks if that fails. So the delivery ID is **random per send**, not a log/comment ID. No event identifier header exists.

### 2. Stability
- (a) Automatic retries: **none in core**. On failure the code only counts:
  ```php
  // Check for a success, which is a 2xx, 301 or 302 Response Code.
  if ( intval( $response_code ) >= 200 && intval( $response_code ) < 303 ) {
      $this->set_failure_count( 0 );
      ...
  } else {
      $this->failed_delivery();
  }
  ```
  `failed_delivery()` increments `failure_count` or disables the webhook. It does not reschedule. Delivery runs as an Action Scheduler action (`woocommerce_deliver_webhook_async`, scheduled with `ActionSchedulerUtil::schedule_single`). An HTTP failure does not throw from `deliver()`. *Inference*: Action Scheduler sees the action as completed, so there is no retry through Action Scheduler either.
- (b) Manual redelivery: no such feature found in the fetched docs or source. **NOT STATED**.

### 3. Body
The payload is built at send time from the current resource. `deliver_request()` calls `$payload = $this->build_payload( $arg );`, which fetches REST endpoint data for the resource id. The REST docs say "for API resources … the response is exactly the same as if requested via the REST API." *Inference*: two sends for the same resource carry the resource's state *at send time*, not at trigger time, so bodies will differ whenever the resource has changed.

### 4. Same event, different IDs / collapsing
- Every send gets a new random `X-WC-Webhook-Delivery-ID` (above).
- Triggers can be **collapsed**. `wc-webhook-functions.php`:
  > // Make webhooks unique - only schedule one webhook every 10 minutes to maintain backward compatibility with WP Cron behaviour seen in WC < 3.5.0.

  This applies per (`webhook_id`, `arg`) while a pending action exists. `is_already_processed()` also "Helps avoid duplication of data being sent for topics that have more than one hook defined" within one request.
- Dedupe recommendation from WooCommerce: **NOT STATED**.

### 5. Retry policy
- No retries (above). HTTP args: `'timeout' => MINUTE_IN_SECONDS` (60 s) and `'redirection' => 0`.
- Disabling: the REST docs say "After 5 consecutive failed deliveries (as defined by a non HTTP 2xx response code), the webhook is disabled". The code is `if ( $failures > apply_filters( 'woocommerce_max_webhook_delivery_failures', 5 ) ) { $this->set_status( 'disabled' ); ... } else { $this->set_failure_count( ++$failures ); }`. *Inference from tracing the code*: with the default of 5, the counter reaches 6 after six failures and the **seventh** consecutive failure disables the webhook. Success in code is **200–302**, not "2xx" as the docs say.

### 6. Can different events share an ID?
*Inference*: collisions are cryptographically unlikely (32 hex characters from `random_bytes`). Not stated by WooCommerce.

---

## Svix

Sources:
- https://docs.svix.com/retries ("Last updated on November 18, 2026")
- https://docs.svix.com/receiving/verifying-payloads/how-manual ("Last updated on November 18, 2026")
- https://docs.svix.com/idempotency (linked from the same site)

### 1. Identifiers
*how-manual*:
> svix-id: the unique message identifier for the webhook message. This identifier is unique across all messages, but will be the same when the same webhook is being resent (e.g. due to a previous failure).
>
> svix-timestamp: timestamp in seconds since epoch.
>
> … Svix also sends the timestamp of the attempt in the svix-timestamp header.

*idempotency* (sender side):
> Create Message / Batch Create Message calls can include an eventId (sometimes referred to as a uid) for each message. These are enforced to be unique across the given Application.

### 2. Stability
- (a) and (b): *idempotency*: "Svix includes a webhook-id header with every webhook request. That ID is unique per message but is reused across retries of the same message." Together with "will be the same when the same webhook is being resent" (quoted above), this covers manual "Resend" too. (*Inference*: the app portal's "manually retry" and "Recover Failed" actions count as resending.)
- The timestamp is per attempt ("the timestamp of the attempt"), so the signature changes per attempt (*Inference*: the signature covers id, timestamp and body, as in Standard Webhooks).

### 3. Body
**NOT STATED**.

### 4. Same event, different IDs
- At-least-once delivery, from *idempotency*: "Svix offers “at least once” delivery semantics. This means that if there are issues during delivery (e.g. networking issues) a message can sometimes be processed twice by the webhook receiver."
- Recommendation: "Consumers can then use this identifier to ensure that they only process each event once, by for example storing the ID in Redis with a 24 hour expiry".
- Whether one message sent to several endpoints shares `svix-id`: **NOT STATED**.

### 5. Retry policy
*retries*:
> Each message is attempted based on the following schedule, where each period is started following the failure of the preceding attempt: Immediately, 5 seconds, 5 minutes, 30 minutes, 2 hours, 5 hours, 10 hours, 10 hours (in addition to the previous)
>
> … returning a 2xx (status code 200-299) response to the webhook message within a reasonable time-frame (30s with Svix). Any other status code, including 3xx redirects are treated as failures.
>
> Retries will be stopped if the receiving end includes the header webhook-delivery: abort-message in its response
>
> Your customers can also use the application portal to manually retry each message at any time, automatically retry (“Recover Failed”) all failed messages starting from a given date, or replay messages that have never been attempted to an endpoint (“Replay Missing”).

`Retry-After` is honoured on a best-effort basis: "the maximum retry delay is limited to 7 days".

### 6. Can different events share an ID?
"This identifier is unique across all messages". Sender `eventId` values are "enforced to be unique across the given Application."

---

## Standard Webhooks (specification)

Source: https://github.com/standard-webhooks/standard-webhooks/blob/d897a9ffdcbb694d8b7fcfbbe18aba43fe0dbddf/spec/standard-webhooks.md

### 1–2. Identifiers and stability
> The timestamp of the attempt is the timestamp of when the webhook attempt has been made. … Every time an attempt is retried the timestamp of the attempt is updated, while the timestamp of the original event remains the same.
>
> The unique identifier is a unique identifier associated with a specific event triggered, and it remains the same no matter how many times a webhook that has failed is retried. The ID is often used as an idempotency key, which lets a consumer ensure that they only process a specific event once, even if sent multiple times maliciously, in error, or due to networking issues.
>
> `webhook-id`: the unique webhook identifier described in the sections above. `webhook-timestamp`: integer unix timestamp (seconds since epoch).

The payload field `timestamp` is "the timestamp of when the event occurred (not necessarily the same of when it was delivered)". Manual replay stability: not addressed separately (**NOT STATED**).

### 3. Body
> it's important to make sure that the payload sent is the same as the payload signed.

Byte-identity across attempts: **NOT STATED**. The signed content is "ID, timestamp and body … concatenated (delimited by full-stops)". *Inference*: the signature changes on each attempt because the timestamp does.

### 4. Dedupe recommendation
> Use the `webhook-id` header as an idempotency key to prevent accidentally processing the same webhook more than once (e.g. save the IDs in redis for 5 minutes).

(Note that Svix suggests 24 hours, against the spec's 5 minutes.) Multiple endpoints are encouraged ("enable customers to add multiple webhook endpoints so that they can receive the same webhook to multiple destinations"). Whether those share `webhook-id`: **NOT STATED**.

### 5. Retry policy (recommendations only)
> It's recommended to retry delivery following a retry schedule spanning multiple days, with an exponential backoff. It's recommended to also add some level of random jitter

Example schedule: Immediately, 5 s, 5 min, 30 min, 2 h, 5 h, 10 h, 14 h, 20 h, 24 h (cumulative 75:35:05).
> A webhook delivery is considered successful if it was responded to with a `2xx` status code … `3xx`: Failure. … `410 Gone`: … Sender should disable the webhook endpoint … A recommended request timeout value for webhooks is somewhere between 15 and 30s.

### 6. Can different events share an ID?
**NOT STATED** beyond "unique identifier associated with a specific event triggered".

---

## BigCommerce, Xero, QuickBooks Online

**Not researched.** All three hosts were refused by this environment's outbound network proxy (`curl: (56) CONNECT tunnel failed, response 403`). Nothing is claimed about them here.

---

## URLs that could not be fetched

| URL | Reason |
|---|---|
| https://developer.bigcommerce.com/docs/integrations/webhooks | Outbound proxy refused the host (HTTP 403 on CONNECT) |
| https://developer.xero.com/documentation/guides/webhooks/overview/ | Outbound proxy refused the host (HTTP 403 on CONNECT) |
| https://developer.intuit.com/app/developer/qbo/docs/develop/webhooks | Outbound proxy refused the host (HTTP 403 on CONNECT) |
| https://shopify.dev/docs/apps/build/webhooks/ignore-duplicates | Fetched, but it **redirects** to `/verify-deliveries`; the content quoted is from that page |
| https://shopify.dev/docs/apps/build/webhooks/subscribe/https | Fetched, but it **redirects** to `/verify-deliveries` (same content as above). No separate "subscribe over HTTPS" page was available |
| GitHub REST `api.github.com/repos/woocommerce/woocommerce/commits` | Refused: GitHub API access in this session is scoped to this repository only. The commit was pinned with `git ls-remote` instead |
