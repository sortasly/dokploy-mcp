import type { WorkflowToolDefinition } from "../types.ts";
import { deploymentWorkflowTools } from "./deployment.ts";

export const workflowTools: WorkflowToolDefinition[] = [
	...deploymentWorkflowTools,
];
