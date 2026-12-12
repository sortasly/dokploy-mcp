import type { McpScope } from "../types.ts";

export const scopeLabels: Record<McpScope, string> = {
	"dokploy.read":
		"Read Dokploy projects, applications, databases, deployments, and server status.",
	"dokploy.write":
		"Create and update Dokploy services, trigger deployments, and modify configuration.",
	"dokploy.destructive":
		"Delete Dokploy resources, remove services, and run destructive administrative operations.",
};

const HTML_ESCAPES: Record<string, string> = {
	"&": "&amp;",
	"<": "&lt;",
	">": "&gt;",
	'"': "&quot;",
	"'": "&#39;",
};

export function escapeHtml(value: string): string {
	return value.replace(
		/[&<>"']/g,
		(character) => HTML_ESCAPES[character] ?? character,
	);
}

// Only this fixed script is allowed to run on the consent page.
const approvalScript = `const approvalForm = document.getElementById("mcp-approval");
const approvalStatus = document.getElementById("mcp-approval-status");
let submitting = false;
approvalForm.addEventListener("submit", (event) => {
	if (submitting) {
		event.preventDefault();
		approvalStatus.textContent = "Already submitted. Please wait for the redirect.";
		return;
	}
	submitting = true;
	approvalStatus.textContent = "Sending your choice...";
});
window.addEventListener("pageshow", (event) => {
	if (event.persisted) {
		submitting = false;
		approvalStatus.textContent = "";
	}
});`;

const approvalScriptHash = new Bun.CryptoHasher("sha256")
	.update(approvalScript)
	.digest("base64");

// Only this fixed script runs on the post-consent redirect handoff page.
// Ending the POST with a 200 document ensures CSP form-action does not block
// multi-hop cross-origin redirects on the OAuth client's callback broker.
const handoffScript = `const link = document.getElementById("mcp-handoff");
if (link instanceof HTMLAnchorElement) window.location.replace(link.href);`;

const handoffScriptHash = new Bun.CryptoHasher("sha256")
	.update(handoffScript)
	.digest("base64");

const pageStyles = `:root{color-scheme:dark;font-family:system-ui,sans-serif;background:#111318;color:#eef2f7}*{box-sizing:border-box}body{margin:0;padding:32px 20px}main{max-width:560px;margin:8vh auto;background:#1b2029;border:1px solid #323c4e;border-radius:16px;padding:32px}h1{font-size:1.6rem;line-height:1.25;margin:0 0 20px}p,li{line-height:1.6}li{margin:10px 0}ul{padding-left:22px}form{margin-top:24px}.approval-status:empty{margin:0}button,.button{display:inline-block;text-decoration:none;font:inherit;font-weight:600;padding:12px 20px;border:1px solid #6b8afd;border-radius:10px;background:#5c7cfa;color:#ffffff;cursor:pointer;margin:4px 8px 4px 0}button[value=deny]{background:transparent;border-color:#4b5568;color:#eef2f7}a{color:#91a7ff}button:focus-visible,a:focus-visible{outline:3px solid #91a7ff;outline-offset:4px}.muted{color:#9aa7bd;font-size:.9rem}@media(max-width:480px){main{padding:24px;margin:4vh auto}button,.button{width:100%;margin:6px 0;text-align:center}}`;

export function oauthPage(
	title: string,
	body: string,
	status = 200,
	guardApprovalForm = false,
): Response {
	return new Response(
		`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escapeHtml(title)} | Dokploy MCP</title><style>
${pageStyles}
</style></head><body><main>${body}</main>${guardApprovalForm ? `<script>${approvalScript}</script>` : ""}</body></html>`,
		{
			status,
			headers: {
				"Content-Type": "text/html; charset=utf-8",
				"Content-Security-Policy": `default-src 'none';${guardApprovalForm ? ` script-src 'sha256-${approvalScriptHash}';` : ""} style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`,
			},
		},
	);
}

export function oauthHandoffPage(redirect: URL): Response {
	const destination = redirect.toString();
	const host = escapeHtml(redirect.host);
	const href = escapeHtml(destination);
	return new Response(
		`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><noscript><meta http-equiv="refresh" content="0;url=${href}"></noscript><title>Returning to ${host} | Dokploy MCP</title><style>
${pageStyles}
</style></head><body><main><h1>Returning to ${host}</h1><p>Finishing your connection to Dokploy MCP...</p><p><a id="mcp-handoff" class="button" href="${href}" rel="noreferrer">Continue to ${host}</a></p></main><script>${handoffScript}</script></body></html>`,
		{
			status: 200,
			headers: {
				"Content-Type": "text/html; charset=utf-8",
				"Content-Security-Policy": `default-src 'none'; script-src 'sha256-${handoffScriptHash}'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`,
			},
		},
	);
}
