import { PXFieldOptions, PXFieldState } from "client-controls";
import { SM304000, Webhook } from "src/screens/SM/SM304000/SM304000";

export interface SM304000_AISIDeduplication extends SM304000 { }

export class SM304000_AISIDeduplication { }

export interface Webhook_AISIDeduplication extends Webhook { }

export class Webhook_AISIDeduplication {
	UsrUseDefaultDedup: PXFieldState<PXFieldOptions.CommitChanges>;
	UsrDeduplicationHeader: PXFieldState;
	UsrIdDedupWindowHours: PXFieldState;
	UsrBodyHashDedupWindowMinutes: PXFieldState;
	UsrFailureResponse: PXFieldState;
}
