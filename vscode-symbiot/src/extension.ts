import * as vscode from "vscode";
import * as path from "path";
import {
  loadTrace,
  findFileData,
  type LoadedTrace,
  type FileLineData,
} from "./trace";
import {
  buildDecorations,
  applyDecorations,
  clearAllDecorations,
  clearDecorations,
  disposeDecorationType,
} from "./decorations";
import { createHoverProvider } from "./hover";

// ── Extension state ──────────────────────────────────────────────────

let currentTrace: LoadedTrace | undefined;
let statusItem: vscode.StatusBarItem;
let decorationsVisible = true;

// ── Helpers ──────────────────────────────────────────────────────────

function getConfig() {
  const cfg = vscode.workspace.getConfiguration("symbiot");
  return {
    enabled: cfg.get<boolean>("enabled", true),
    minCyclePct: cfg.get<number>("minCyclePct", 0.1),
    showEstimated: cfg.get<boolean>("showEstimatedEvents", false),
  };
}

function getFileDataForUri(uri: vscode.Uri): FileLineData | undefined {
  if (!currentTrace) return undefined;
  return findFileData(currentTrace.index, uri.fsPath);
}

// ── Decoration application ───────────────────────────────────────────

function decorateEditor(editor: vscode.TextEditor): void {
  if (!currentTrace || !decorationsVisible || !getConfig().enabled) {
    clearDecorations(editor);
    return;
  }

  const fileData = getFileDataForUri(editor.document.uri);
  if (!fileData) {
    clearDecorations(editor);
    return;
  }

  const cfg = getConfig();
  const options = buildDecorations(
    fileData,
    currentTrace.raw.total_samples.cycles,
    currentTrace.raw.sample_config,
    cfg.minCyclePct,
    cfg.showEstimated,
  );
  applyDecorations(editor, options);
}

function decorateAllEditors(): void {
  for (const editor of vscode.window.visibleTextEditors) {
    decorateEditor(editor);
  }
}

// ── Status bar ───────────────────────────────────────────────────────

function updateStatusBar(): void {
  if (!currentTrace) {
    statusItem.text = "$(flame) Symbiot: no trace";
    statusItem.tooltip = "Click to load a .symbiot trace file";
    statusItem.command = "symbiot.loadTrace";
    statusItem.show();
    return;
  }

  const t = currentTrace.raw;
  const fileCount = t.files.length;
  const totalSamples = t.total_samples.cycles;
  const name = path.basename(currentTrace.filePath, ".symbiot");
  statusItem.text = `$(flame) ${name}: ${fileCount} files, ${totalSamples.toLocaleString()} cy`;
  statusItem.tooltip = [
    `Trace: ${currentTrace.filePath}`,
    `Profile: ${t.name}`,
    `Duration: ${t.duration_secs.toFixed(1)}s`,
    `System: ${t.system.cpu_model}`,
    `Total samples: ${totalSamples.toLocaleString()} cycles`,
    `Unresolved: ${t.unresolved_samples.toLocaleString()}`,
  ].join("\n");
  statusItem.command = "symbiot.loadTrace";
  statusItem.show();
}

// ── Trace loading ────────────────────────────────────────────────────

async function doLoadTrace(filePath: string): Promise<void> {
  try {
    currentTrace = loadTrace(filePath);
    const t = currentTrace.raw;
    vscode.window.showInformationMessage(
      `Symbiot: loaded ${t.name} — ${t.files.length} files, ${t.total_samples.cycles.toLocaleString()} cycle samples`,
    );
    updateStatusBar();
    decorateAllEditors();
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    vscode.window.showErrorMessage(`Symbiot: failed to load trace — ${msg}`);
  }
}

async function discoverAndLoad(): Promise<void> {
  const files = await vscode.workspace.findFiles("**/*.symbiot", null, 50);
  if (files.length === 0) return;

  // Pick most recently modified
  let best = files[0];
  let bestMtime = 0;
  for (const f of files) {
    try {
      const stat = await vscode.workspace.fs.stat(f);
      if (stat.mtime > bestMtime) {
        bestMtime = stat.mtime;
        best = f;
      }
    } catch {
      // skip inaccessible files
    }
  }

  await doLoadTrace(best.fsPath);
}

// ── Commands ─────────────────────────────────────────────────────────

async function cmdLoadTrace(): Promise<void> {
  const uris = await vscode.window.showOpenDialog({
    canSelectFiles: true,
    canSelectMany: false,
    filters: { "Symbiot Trace": ["symbiot"] },
    title: "Select .symbiot trace file",
  });
  if (uris && uris.length > 0) {
    await doLoadTrace(uris[0].fsPath);
  }
}

async function cmdGoToHottest(): Promise<void> {
  if (!currentTrace || currentTrace.raw.hottest_lines.length === 0) {
    vscode.window.showWarningMessage("Symbiot: no trace loaded or no hot lines");
    return;
  }

  const hot = currentTrace.raw.hottest_lines[0];
  const uri = vscode.Uri.file(hot.file);

  try {
    const doc = await vscode.workspace.openTextDocument(uri);
    const editor = await vscode.window.showTextDocument(doc);
    const line = hot.line - 1; // 0-based
    const range = new vscode.Range(line, 0, line, 0);
    editor.selection = new vscode.Selection(range.start, range.start);
    editor.revealRange(range, vscode.TextEditorRevealType.InCenter);
  } catch {
    vscode.window.showWarningMessage(
      `Symbiot: cannot open ${hot.file}:${hot.line}`,
    );
  }
}

function cmdToggle(): void {
  decorationsVisible = !decorationsVisible;
  if (decorationsVisible) {
    decorateAllEditors();
  } else {
    clearAllDecorations();
  }
  vscode.window.showInformationMessage(
    `Symbiot: decorations ${decorationsVisible ? "enabled" : "disabled"}`,
  );
}

function cmdClear(): void {
  currentTrace = undefined;
  clearAllDecorations();
  updateStatusBar();
  vscode.window.showInformationMessage("Symbiot: trace cleared");
}

// ── Activation ───────────────────────────────────────────────────────

export function activate(ctx: vscode.ExtensionContext): void {
  // Status bar
  statusItem = vscode.window.createStatusBarItem(
    vscode.StatusBarAlignment.Right,
    50,
  );
  ctx.subscriptions.push(statusItem);

  // Commands
  ctx.subscriptions.push(
    vscode.commands.registerCommand("symbiot.loadTrace", cmdLoadTrace),
    vscode.commands.registerCommand("symbiot.goToHottest", cmdGoToHottest),
    vscode.commands.registerCommand("symbiot.toggleDecorations", cmdToggle),
    vscode.commands.registerCommand("symbiot.clearTrace", cmdClear),
  );

  // Hover provider (all languages)
  ctx.subscriptions.push(
    vscode.languages.registerHoverProvider(
      { scheme: "file" },
      createHoverProvider(
        (uri) => getFileDataForUri(uri),
        () => currentTrace?.raw,
      ),
    ),
  );

  // React to editor changes
  ctx.subscriptions.push(
    vscode.window.onDidChangeActiveTextEditor((editor) => {
      if (editor) decorateEditor(editor);
    }),
    vscode.window.onDidChangeVisibleTextEditors(() => decorateAllEditors()),
  );

  // React to config changes
  ctx.subscriptions.push(
    vscode.workspace.onDidChangeConfiguration((e) => {
      if (e.affectsConfiguration("symbiot")) {
        decorateAllEditors();
      }
    }),
  );

  // Watch for new .symbiot files
  const watcher = vscode.workspace.createFileSystemWatcher("**/*.symbiot");
  watcher.onDidCreate((uri) => doLoadTrace(uri.fsPath));
  watcher.onDidChange((uri) => {
    // Reload if the changed file is the currently loaded one
    if (currentTrace && uri.fsPath === currentTrace.filePath) {
      doLoadTrace(uri.fsPath);
    }
  });
  ctx.subscriptions.push(watcher);

  // Cleanup
  ctx.subscriptions.push({ dispose: disposeDecorationType });

  // Auto-discover on activation
  discoverAndLoad();
  updateStatusBar();
}

export function deactivate(): void {
  clearAllDecorations();
  disposeDecorationType();
}
