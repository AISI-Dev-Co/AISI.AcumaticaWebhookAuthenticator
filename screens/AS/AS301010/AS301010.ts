import {
	createCollection,
	createSingle,
	PXScreen,
	graphInfo,
	viewInfo,
	PXView,
	PXActionState,
	columnConfig,
	gridConfig,
	PXFieldState,
	PXFieldOptions,
	GridPreset
} from "client-controls";

@graphInfo({graphType: "AISI.AcumaticaWebhookAuthenticator.Acumatica.AISIWebhookRetryProc", primaryView: "Filter"})
export class AS301010 extends PXScreen {

	Discard: PXActionState;

	Filter = createSingle(AISIWebhookRetryFilter);

	@viewInfo({ containerName: "Retries" })
	Retries = createCollection(AISIWebhookRetry);
}

export class AISIWebhookRetryFilter extends PXView {
	Status: PXFieldState<PXFieldOptions.CommitChanges>;
	WebHookID: PXFieldState<PXFieldOptions.CommitChanges>;
}

@gridConfig({
	preset: GridPreset.Processing
})
export class AISIWebhookRetry extends PXView {
	@columnConfig({ allowCheckAll: true })
	Selected: PXFieldState<PXFieldOptions.CommitChanges>;
	RetryID: PXFieldState;
	WebHookID: PXFieldState;
	ReceivedOn: PXFieldState;
	Status: PXFieldState;
	KeySource: PXFieldState;
	DeduplicationKey: PXFieldState;
	OriginalRetryID: PXFieldState;
	AttemptCount: PXFieldState;
	LastAttemptOn: PXFieldState;
	TraceIdentifier: PXFieldState;
	HandlerType: PXFieldState;
	Method: PXFieldState;
	ContentType: PXFieldState;
	FailureMessage: PXFieldState;
}
