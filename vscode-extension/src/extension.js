const vscode = require("vscode");
const childProcess = require("child_process");

function activate(context) {
  const disposable = vscode.commands.registerCommand("mcpAudit.scanWorkspace", async () => {
    const folders = vscode.workspace.workspaceFolders;
    if (!folders || folders.length === 0) {
      vscode.window.showWarningMessage("Open a workspace before running mcp-audit.");
      return;
    }

    const config = vscode.workspace.getConfiguration("mcpAudit");
    const executable = config.get("executablePath", "mcp-audit");
    const failOn = config.get("failOn", "none");
    const cwd = folders[0].uri.fsPath;

    const output = vscode.window.createOutputChannel("mcp-audit");
    output.clear();
    output.show(true);
    output.appendLine(`Running ${executable} scan --path ${cwd}`);

    const result = await run(executable, ["scan", "--path", cwd, "--format", "markdown", "--fail-on", failOn], cwd);
    output.append(result.stderr);

    const doc = await vscode.workspace.openTextDocument({
      language: "markdown",
      content: result.stdout || result.stderr,
    });
    await vscode.window.showTextDocument(doc, { preview: false });

    if (result.code > 1) {
      vscode.window.showErrorMessage(`mcp-audit failed with exit code ${result.code}.`);
    } else if (result.code === 1) {
      vscode.window.showWarningMessage("mcp-audit found findings at or above the configured threshold.");
    } else {
      vscode.window.showInformationMessage("mcp-audit scan completed.");
    }
  });

  context.subscriptions.push(disposable);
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
};
