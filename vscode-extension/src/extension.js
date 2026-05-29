const vscode = require("vscode");
const childProcess = require("child_process");

function activate(context) {
  const diagnostics = vscode.languages.createDiagnosticCollection("mcp-audit");
  context.subscriptions.push(diagnostics);

  const disposable = vscode.commands.registerCommand("mcpAudit.scanWorkspace", async () => {
    const folders = vscode.workspace.workspaceFolders;
    if (!folders || folders.length === 0) {
      vscode.window.showWarningMessage("Open a workspace before running mcp-audit.");
      return;
    }

    const config = vscode.workspace.getConfiguration("mcpAudit");
    const executableInspection = config.inspect("executablePath");
    if (hasWorkspaceExecutablePath(executableInspection)) {
      vscode.window.showErrorMessage("mcp-audit executablePath must be configured in user settings, not workspace settings.");
      return;
    }
    const executable = config.get("executablePath", "mcp-audit");
    const failOn = config.get("failOn", "none");
    const diagnosticsEnabled = config.get("diagnostics.enabled", true);
    const cwd = folders[0].uri.fsPath;

    const output = vscode.window.createOutputChannel("mcp-audit");
    output.clear();
    output.show(true);
    output.appendLine(`Running ${executable} scan --path ${cwd}`);

    const jsonResult = await run(executable, ["scan", "--path", cwd, "--format", "json", "--fail-on", failOn], cwd);
    output.append(jsonResult.stderr);

    diagnostics.clear();
    const parsed = parseScanResult(jsonResult.stdout);
    if (diagnosticsEnabled && parsed) {
      publishDiagnostics(diagnostics, parsed, cwd);
    }

    const result = await run(executable, ["scan", "--path", cwd, "--format", "markdown", "--fail-on", failOn], cwd);
    output.append(result.stderr);

    const doc = await vscode.workspace.openTextDocument({
      language: "markdown",
      content: result.stdout || result.stderr,
    });
    await vscode.window.showTextDocument(doc, { preview: false });

    const exitCode = Math.max(jsonResult.code, result.code);
    if (exitCode > 1) {
      vscode.window.showErrorMessage(`mcp-audit failed with exit code ${exitCode}.`);
    } else if (exitCode === 1) {
      vscode.window.showWarningMessage("mcp-audit found findings at or above the configured threshold.");
    } else {
      vscode.window.showInformationMessage("mcp-audit scan completed.");
    }
  });

  context.subscriptions.push(disposable);
}

function parseScanResult(value) {
  if (!value) {
    return null;
  }
  try {
    return JSON.parse(value);
  } catch {
    return null;
  }
}

function publishDiagnostics(collection, scanResult, workspacePath) {
  const byFile = new Map();
  for (const finding of scanResult.findings || []) {
    const evidence = Array.isArray(finding.evidence) && finding.evidence.length > 0 ? finding.evidence : [{ path: workspacePath, line: 1 }];
    for (const item of evidence) {
      const targetPath = item.path || workspacePath;
      const uri = vscode.Uri.file(resolvePath(targetPath, workspacePath));
      const line = Math.max((item.line || 1) - 1, 0);
      const range = new vscode.Range(line, 0, line, 1);
      const diagnostic = new vscode.Diagnostic(range, `${finding.id}: ${finding.title}`, severityFor(finding.severity));
      diagnostic.source = "mcp-audit";
      diagnostic.code = finding.id;
      diagnostic.relatedInformation = [
        new vscode.DiagnosticRelatedInformation(new vscode.Location(uri, range), finding.remediation || finding.description || "Review this MCP audit finding."),
      ];
      const current = byFile.get(uri.toString()) || { uri, diagnostics: [] };
      current.diagnostics.push(diagnostic);
      byFile.set(uri.toString(), current);
    }
  }
  for (const item of byFile.values()) {
    collection.set(item.uri, item.diagnostics);
  }
}

function resolvePath(value, workspacePath) {
  if (!value || value === ".") {
    return workspacePath;
  }
  if (value.startsWith("/")) {
    return value;
  }
  return `${workspacePath}/${value}`;
}

function severityFor(severity) {
  switch (severity) {
    case "critical":
    case "high":
      return vscode.DiagnosticSeverity.Error;
    case "medium":
      return vscode.DiagnosticSeverity.Warning;
    case "low":
      return vscode.DiagnosticSeverity.Information;
    default:
      return vscode.DiagnosticSeverity.Hint;
  }
}

function hasWorkspaceExecutablePath(inspection) {
  return Boolean(inspection && (inspection.workspaceValue !== undefined || inspection.workspaceFolderValue !== undefined));
}

function run(command, args, cwd) {
  return new Promise((resolve) => {
    const child = childProcess.spawn(command, args, { cwd, shell: false });
    let stdout = "";
    let stderr = "";

    child.stdout.on("data", (chunk) => {
      stdout += chunk.toString();
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk.toString();
    });
    child.on("error", (error) => {
      resolve({ code: 2, stdout, stderr: `${stderr}${error.message}\n` });
    });
    child.on("close", (code) => {
      resolve({ code: code || 0, stdout, stderr });
    });
  });
}

function deactivate() {}

module.exports = {
  activate,
  deactivate,
  hasWorkspaceExecutablePath,
};
