#!/usr/bin/env node
/**
 * git-mcp-server — secure, git-aware MCP server
 *
 * All file and shell operations are sandboxed to the allowed roots
 * passed via --allow-dir (repeatable) or the ALLOWED_DIRS env var.
 *
 * Usage:
 *   node dist/index.js --allow-dir /home/user/projects/my-repo
 *   node dist/index.js --allow-dir /repo1 --allow-dir /repo2
 *   ALLOWED_DIRS=/repo1:/repo2 node dist/index.js
 */

import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
  Tool,
} from "@modelcontextprotocol/sdk/types.js";
import * as fs from "node:fs/promises";
import * as path from "node:path";
import { exec } from "node:child_process";
import { promisify } from "node:util";
import simpleGit, { SimpleGit } from "simple-git";

const execAsync = promisify(exec);

// ─── Security: path sandboxing ───────────────────────────────────────────────

function parseAllowedDirs(): string[] {
  const dirs: string[] = [];

  // --allow-dir flags
  const args = process.argv.slice(2);
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--allow-dir" && args[i + 1]) {
      dirs.push(path.resolve(args[++i]));
    }
  }

  // ALLOWED_DIRS env var (colon-separated on Unix, semicolon on Windows)
  const envDirs = process.env.ALLOWED_DIRS;
  if (envDirs) {
    const sep = process.platform === "win32" ? ";" : ":";
    dirs.push(...envDirs.split(sep).map((d) => path.resolve(d.trim())).filter(Boolean));
  }

  if (dirs.length === 0) {
    console.error(
      "ERROR: No allowed directories configured.\n" +
      "Pass --allow-dir /path/to/repo or set ALLOWED_DIRS=/path/to/repo"
    );
    process.exit(1);
  }

  return [...new Set(dirs)]; // deduplicate
}

const ALLOWED_DIRS = parseAllowedDirs();

/** Resolves and validates that `target` is inside one of the allowed dirs. */
function assertSafe(target: string): string {
  const resolved = path.resolve(target);
  const ok = ALLOWED_DIRS.some(
    (allowed) => resolved === allowed || resolved.startsWith(allowed + path.sep)
  );
  if (!ok) {
    throw new Error(
      `Access denied: "${resolved}" is outside the allowed directories:\n` +
      ALLOWED_DIRS.map((d) => `  ${d}`).join("\n")
    );
  }
  return resolved;
}

/** Returns a git client rooted at the (validated) repo path. */
function git(repoPath: string): SimpleGit {
  const safe = assertSafe(repoPath);
  return simpleGit(safe);
}

// ─── Blocked shell commands ───────────────────────────────────────────────────

const BLOCKED_PATTERNS = [
  /\brm\s+-rf?\b/,
  /\bmkfs\b/,
  /\bdd\b.*of=/,
  />\s*\/dev\//,
  /\bsudo\b/,
  /\bchmod\s+777\b/,
  /\bcurl\b.*\|\s*(ba)?sh/,
  /\bwget\b.*\|\s*(ba)?sh/,
  /\beval\b/,
];

function assertSafeCommand(cmd: string): void {
  for (const pat of BLOCKED_PATTERNS) {
    if (pat.test(cmd)) {
      throw new Error(`Blocked command pattern detected: ${pat}`);
    }
  }
}

// ─── Tool definitions ─────────────────────────────────────────────────────────

const TOOLS: Tool[] = [
  // ── Context ─────────────────────────────────────────────────────────────────
  {
    name: "get_context",
    description:
      "Returns the allowed working directories and the default starting directory. " +
      "Always call this first at the start of a session to orient yourself before " +
      "calling any other tools.",
    inputSchema: {
      type: "object",
      properties: {},
    },
  },

  // ── File tools ──────────────────────────────────────────────────────────────
  {
    name: "read_file",
    description: "Read a file inside an allowed directory. Supports line ranges via start_line and end_line.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Absolute path to the file." },
        start_line: { type: "number", description: "Start line (1-indexed). Defaults to 1." },
        end_line: { type: "number", description: "End line (1-indexed, inclusive). Defaults to EOF." },
      },
      required: ["path"],
    },
  },
  {
    name: "read_multiple_files",
    description: "Read multiple files in one call. Returns each file's content.",
    inputSchema: {
      type: "object",
      properties: {
        paths: { type: "array", items: { type: "string" }, description: "List of absolute file paths." },
      },
      required: ["paths"],
    },
  },
  {
    name: "list_directory",
    description:
      "List files and directories at a given path (non-recursive). " +
      "Always use absolute paths from get_context — do NOT use relative paths.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Absolute directory path to list." },
        show_hidden: { type: "boolean", description: "Include dotfiles. Default false." },
      },
      required: ["path"],
    },
  },
  {
    name: "directory_tree",
    description: "Recursively list a directory tree (depth-limited to avoid huge output).",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Absolute root directory path." },
        max_depth: { type: "number", description: "Max depth (default 4)." },
      },
      required: ["path"],
    },
  },
  {
    name: "write_file",
    description: "Write (or overwrite) a file with the given content.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Absolute path to the file." },
        content: { type: "string" },
      },
      required: ["path", "content"],
    },
  },
  {
    name: "edit_file",
    description:
      "Apply a targeted search-and-replace to a file. " +
      "`old_str` must match exactly once. Returns a unified diff.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Absolute path to the file." },
        old_str: { type: "string", description: "Exact text to find." },
        new_str: { type: "string", description: "Text to replace it with." },
      },
      required: ["path", "old_str", "new_str"],
    },
  },
  {
    name: "create_directory",
    description: "Create a directory (including nested parents).",
    inputSchema: { path: { type: "string", description: "Absolute path." } },
    required: ["path"],
  },
  {
    name: "delete_file",
    description: "Delete a single file. Will NOT delete directories.",
    inputSchema: { path: { type: "string", description: "Absolute path to the file." } },
    required: ["path"],
  },
  {
    name: "move_file",
    description: "Move or rename a file or directory within allowed dirs.",
    inputSchema: {
      source: { type: "string", description: "Absolute source path." },
      destination: { type: "string", description: "Absolute destination path." },
    },
    required: ["source", "destination"],
  },
  {
    name: "search_files",
    description: "Search for a regex pattern across files in a directory.",
    inputSchema: {
      path: { type: "string", description: "Absolute directory path to search." },
      pattern: { type: "string", description: "Regex pattern." },
      file_glob: {
        type: "string",
        description: "Optional glob filter, e.g. '*.ts'. Default: all files.",
      },
      max_results: { type: "number", description: "Max matches to return (default 50)." },
    },
    required: ["path", "pattern"],
  },

  // ── Shell ────────────────────────────────────────────────────────────────────
  {
    name: "run_command",
    description:
      "Run a shell command inside one of the allowed directories. " +
      "Dangerous patterns (rm -rf, sudo, etc.) are blocked. " +
      "Always provide an absolute path for cwd — use get_context to get valid paths. " +
      "stdout + stderr are returned.",
    inputSchema: {
      type: "object",
      properties: {
        command: { type: "string" },
        cwd: {
          type: "string",
          description: "Absolute working directory path (must be inside an allowed dir).",
        },
        timeout_ms: {
          type: "number",
          description: "Timeout in milliseconds (default 15000).",
        },
      },
      required: ["command", "cwd"],
    },
  },

  // ── Git ──────────────────────────────────────────────────────────────────────
  {
    name: "git_status",
    description:
      "Show the working tree status of a repository. " +
      "repo_path must be an absolute path to the repository root — use get_context to find valid paths.",
    inputSchema: {
      type: "object",
      properties: {
        repo_path: { type: "string", description: "Absolute path to the git repository root." },
      },
      required: ["repo_path"],
    },
  },
  {
    name: "git_diff",
    description: "Show changes between commits, the index, or the working tree.",
    inputSchema: {
      type: "object",
      properties: {
        repo_path: { type: "string", description: "Absolute path to the git repository root." },
        staged: { type: "boolean", description: "Diff staged (index) changes. Default false." },
        file_path: { type: "string", description: "Limit diff to a specific file." },
        from_ref: { type: "string", description: "Base ref (commit / branch / tag)." },
        to_ref: { type: "string", description: "Target ref. Defaults to working tree." },
      },
      required: ["repo_path"],
    },
  },
  {
    name: "git_log",
    description: "Show recent commit history.",
    inputSchema: {
      type: "object",
      properties: {
        repo_path: { type: "string", description: "Absolute path to the git repository root." },
        max_count: { type: "number", description: "Number of commits (default 20)." },
        branch: { type: "string", description: "Branch to query (default: current)." },
        file_path: { type: "string", description: "Limit to commits touching this file." },
      },
      required: ["repo_path"],
    },
  },
  {
    name: "git_branch",
    description: "List, create, or delete branches.",
    inputSchema: {
      type: "object",
      properties: {
        repo_path: { type: "string", description: "Absolute path to the git repository root." },
        action: {
          type: "string",
          enum: ["list", "create", "delete", "rename"],
          description: "'list' (default), 'create', 'delete', or 'rename'.",
        },
        name: { type: "string", description: "Branch name (required for create/delete/rename)." },
        new_name: { type: "string", description: "New name (required for rename)." },
        force: { type: "boolean", description: "Force delete. Default false." },
      },
      required: ["repo_path"],
    },
  },
  {
    name: "git_checkout",
    description: "Switch branch or restore files.",
    inputSchema: {
      type: "object",
      properties: {
        repo_path: { type: "string", description: "Absolute path to the git repository root." },
        target: { type: "string", description: "Branch name, commit hash, or tag." },
        create: { type: "boolean", description: "Create the branch if it doesn't exist (-b)." },
      },
      required: ["repo_path", "target"],
    },
  },
  {
    name: "git_add",
    description: "Stage files for commit.",
    inputSchema: {
      type: "object",
      properties: {
        repo_path: { type: "string", description: "Absolute path to the git repository root." },
        files: {
          type: "array",
          items: { type: "string" },
          description: "Files to stage. Pass ['.'] to stage everything.",
        },
      },
      required: ["repo_path", "files"],
    },
  },
  {
    name: "git_commit",
    description: "Commit staged changes.",
    inputSchema: {
      type: "object",
      properties: {
        repo_path: { type: "string", description: "Absolute path to the git repository root." },
        message: { type: "string" },
        author_name: { type: "string", description: "Override commit author name." },
        author_email: { type: "string", description: "Override commit author email." },
      },
      required: ["repo_path", "message"],
    },
  },
  {
    name: "git_push",
    description: "Push commits to a remote.",
    inputSchema: {
      type: "object",
      properties: {
        repo_path: { type: "string", description: "Absolute path to the git repository root." },
        remote: { type: "string", description: "Remote name (default: origin)." },
        branch: { type: "string", description: "Branch to push (default: current)." },
        set_upstream: { type: "boolean", description: "Set upstream tracking (-u). Default false." },
      },
      required: ["repo_path"],
    },
  },
  {
    name: "git_pull",
    description: "Fetch and merge from a remote.",
    inputSchema: {
      type: "object",
      properties: {
        repo_path: { type: "string", description: "Absolute path to the git repository root." },
        remote: { type: "string", description: "Remote name (default: origin)." },
        branch: { type: "string", description: "Branch to pull (default: current)." },
        rebase: { type: "boolean", description: "Use rebase instead of merge. Default false." },
      },
      required: ["repo_path"],
    },
  },
  {
    name: "git_stash",
    description: "Stash or pop uncommitted changes.",
    inputSchema: {
      type: "object",
      properties: {
        repo_path: { type: "string", description: "Absolute path to the git repository root." },
        action: {
          type: "string",
          enum: ["save", "pop", "list", "drop"],
          description: "'save', 'pop', 'list', or 'drop'.",
        },
        message: { type: "string", description: "Stash message (for save)." },
      },
      required: ["repo_path", "action"],
    },
  },
];

// ─── Tool handlers ────────────────────────────────────────────────────────────

async function handleTool(
  name: string,
  args: Record<string, unknown>
): Promise<string> {
  switch (name) {

    // ── Context ────────────────────────────────────────────────────────────────
    case "get_context": {
      return [
        `Default working directory: ${ALLOWED_DIRS[0]}`,
        `All allowed directories:`,
        ...ALLOWED_DIRS.map((d) => `  ${d}`),
        ``,
        `Always use these absolute paths when calling any tool.`,
        `Do NOT use relative paths or assume any other working directory.`,
      ].join("\n");
    }

    // ── File ──────────────────────────────────────────────────────────────────
    case "read_file": {
      const p = assertSafe(args.path as string);
      const content = await fs.readFile(p, "utf8");
      const lines = content.split("\n");
      
      // Defaults: start=1, end=lines.length
      const startIdx = Math.max(1, (args.start_line as number) ?? 1) - 1; // Convert to 0-indexed
      const endIdx = Math.max(startIdx + 1, (args.end_line as number) ?? lines.length);
      
      if (startIdx >= endIdx) {
        return ""; // Empty range
      }
      
      return lines.slice(startIdx, endIdx).join("\n");
    }

    case "read_multiple_files": {
      const paths = args.paths as string[];
      const results: string[] = [];
      for (const fp of paths) {
        const p = assertSafe(fp);
        try {
          const content = await fs.readFile(p, "utf8");
          results.push(`=== ${p} ===\n${content}`);
        } catch (e) {
          results.push(`=== ${p} ===\nERROR: ${e}`);
        }
      }
      return results.join("\n\n");
    }

    case "list_directory": {
      const p = assertSafe(args.path as string);
      const showHidden = (args.show_hidden as boolean) ?? false;
      const entries = await fs.readdir(p, { withFileTypes: true });
      const filtered = showHidden ? entries : entries.filter((e) => !e.name.startsWith("."));
      return filtered
        .map((e) => `${e.isDirectory() ? "[DIR] " : "[FILE]"} ${e.name}`)
        .join("\n");
    }

    case "directory_tree": {
      const rootPath = assertSafe(args.path as string);
      const maxDepth = (args.max_depth as number) ?? 4;

      async function walk(dir: string, depth: number): Promise<string> {
        if (depth > maxDepth) return "";
        const entries = await fs.readdir(dir, { withFileTypes: true });
        const lines: string[] = [];
        for (const e of entries) {
          if (e.name.startsWith(".")) continue;
          const indent = "  ".repeat(depth);
          if (e.isDirectory()) {
            lines.push(`${indent}${e.name}/`);
            lines.push(await walk(path.join(dir, e.name), depth + 1));
          } else {
            lines.push(`${indent}${e.name}`);
          }
        }
        return lines.filter(Boolean).join("\n");
      }

      return await walk(rootPath, 0);
    }

    case "write_file": {
      const p = assertSafe(args.path as string);
      await fs.mkdir(path.dirname(p), { recursive: true });
      await fs.writeFile(p, args.content as string, "utf8");
      return `Written ${p}`;
    }

    case "edit_file": {
      const p = assertSafe(args.path as string);
      const original = await fs.readFile(p, "utf8");
      const oldStr = args.old_str as string;
      const newStr = args.new_str as string;

      const count = original.split(oldStr).length - 1;
      if (count === 0) throw new Error("old_str not found in file.");
      if (count > 1) throw new Error(`old_str found ${count} times — must be unique.`);

      const updated = original.replace(oldStr, newStr);
      await fs.writeFile(p, updated, "utf8");

      // Simple inline diff
      const oldLines = original.split("\n");
      const newLines = updated.split("\n");
      const diffLines: string[] = [`--- ${p}`, `+++ ${p}`];
      for (let i = 0; i < Math.max(oldLines.length, newLines.length); i++) {
        const o = oldLines[i];
        const n = newLines[i];
        if (o !== n) {
          if (o !== undefined) diffLines.push(`- ${o}`);
          if (n !== undefined) diffLines.push(`+ ${n}`);
        }
      }
      return diffLines.join("\n");
    }

    case "create_directory": {
      const p = assertSafe(args.path as string);
      await fs.mkdir(p, { recursive: true });
      return `Directory created: ${p}`;
    }

    case "delete_file": {
      const p = assertSafe(args.path as string);
      const stat = await fs.stat(p);
      if (stat.isDirectory()) throw new Error("Use run_command to remove directories explicitly.");
      await fs.unlink(p);
      return `Deleted: ${p}`;
    }

    case "move_file": {
      const src = assertSafe(args.source as string);
      const dst = assertSafe(args.destination as string);
      await fs.rename(src, dst);
      return `Moved ${src} → ${dst}`;
    }

    case "search_files": {
      const rootPath = assertSafe(args.path as string);
      const pattern = new RegExp(args.pattern as string, "gm");
      const glob = (args.file_glob as string) ?? "*";
      const maxResults = (args.max_results as number) ?? 50;
      const matches: string[] = [];

      async function search(dir: string): Promise<void> {
        if (matches.length >= maxResults) return;
        const entries = await fs.readdir(dir, { withFileTypes: true });
        for (const e of entries) {
          if (matches.length >= maxResults) break;
          const full = path.join(dir, e.name);
          if (e.isDirectory() && !e.name.startsWith(".") && e.name !== "node_modules") {
            await search(full);
          } else if (e.isFile()) {
            if (glob !== "*" && !e.name.endsWith(glob.replace("*", ""))) continue;
            try {
              const content = await fs.readFile(full, "utf8");
              const lines = content.split("\n");
              lines.forEach((line, idx) => {
                if (pattern.test(line) && matches.length < maxResults) {
                  matches.push(`${full}:${idx + 1}: ${line.trim()}`);
                }
                pattern.lastIndex = 0;
              });
            } catch {
              // skip binary files
            }
          }
        }
      }

      await search(rootPath);
      return matches.length > 0 ? matches.join("\n") : "No matches found.";
    }

    // ── Shell ──────────────────────────────────────────────────────────────────
    case "run_command": {
      const cmd = args.command as string;
      const cwd = assertSafe(args.cwd as string);
      const timeout = (args.timeout_ms as number) ?? 15_000;
      assertSafeCommand(cmd);

      const { stdout, stderr } = await execAsync(cmd, { cwd, timeout });
      const out = [stdout, stderr].filter(Boolean).join("\n--- stderr ---\n");
      return out || "(no output)";
    }

    // ── Git ────────────────────────────────────────────────────────────────────
    case "git_status": {
      const g = git(args.repo_path as string);
      const status = await g.status();
      const lines: string[] = [
        `Branch: ${status.current}`,
        `Ahead: ${status.ahead}  Behind: ${status.behind}`,
        status.staged.length ? `\nStaged:\n${status.staged.map((f) => `  M ${f}`).join("\n")}` : "",
        status.modified.length ? `\nModified:\n${status.modified.map((f) => `  M ${f}`).join("\n")}` : "",
        status.not_added.length ? `\nUntracked:\n${status.not_added.map((f) => `  ? ${f}`).join("\n")}` : "",
        status.deleted.length ? `\nDeleted:\n${status.deleted.map((f) => `  D ${f}`).join("\n")}` : "",
        status.conflicted.length ? `\nConflicts:\n${status.conflicted.map((f) => `  C ${f}`).join("\n")}` : "",
      ];
      return lines.filter(Boolean).join("\n") || "Working tree clean.";
    }

    case "git_diff": {
      const g = git(args.repo_path as string);
      const staged = (args.staged as boolean) ?? false;
      const filePath = args.file_path as string | undefined;
      const fromRef = args.from_ref as string | undefined;
      const toRef = args.to_ref as string | undefined;

      let diffArgs: string[] = [];
      if (fromRef && toRef) diffArgs = [fromRef, toRef];
      else if (fromRef) diffArgs = [fromRef];
      if (staged) diffArgs.push("--staged");
      if (filePath) diffArgs.push("--", filePath);

      const diff = await g.diff(diffArgs);
      return diff || "No differences.";
    }

    case "git_log": {
      const g = git(args.repo_path as string);
      const maxCount = (args.max_count as number) ?? 20;
      const branch = args.branch as string | undefined;
      const filePath = args.file_path as string | undefined;

      const log = await g.log(
        filePath ? { maxCount, file: filePath } : { maxCount, ...(branch ? { from: branch } : {}) }
      );

      return log.all
        .map((c) => `${c.hash.slice(0, 8)} ${c.date.slice(0, 10)} ${c.author_name}: ${c.message}`)
        .join("\n");
    }

    case "git_branch": {
      const g = git(args.repo_path as string);
      const action = (args.action as string) ?? "list";
      const name = args.name as string | undefined;
      const newName = args.new_name as string | undefined;
      const force = (args.force as boolean) ?? false;

      if (action === "list") {
        const branches = await g.branch();
        return Object.values(branches.branches)
          .map((b) => `${b.current ? "* " : "  "}${b.name}`)
          .join("\n");
      }
      if (action === "create") {
        if (!name) throw new Error("name required for create");
        await g.checkoutLocalBranch(name);
        return `Created and switched to branch: ${name}`;
      }
      if (action === "delete") {
        if (!name) throw new Error("name required for delete");
        await g.deleteLocalBranch(name, force);
        return `Deleted branch: ${name}`;
      }
      if (action === "rename") {
        if (!name || !newName) throw new Error("name and new_name required for rename");
        await g.raw(["branch", "-m", name, newName]);
        return `Renamed branch ${name} → ${newName}`;
      }
      throw new Error(`Unknown action: ${action}`);
    }

    case "git_checkout": {
      const g = git(args.repo_path as string);
      const target = args.target as string;
      const create = (args.create as boolean) ?? false;
      if (create) {
        await g.checkoutLocalBranch(target);
        return `Created and checked out: ${target}`;
      }
      await g.checkout(target);
      return `Checked out: ${target}`;
    }

    case "git_add": {
      const g = git(args.repo_path as string);
      const files = args.files as string[];
      await g.add(files);
      return `Staged: ${files.join(", ")}`;
    }

    case "git_commit": {
      const g = git(args.repo_path as string);
      const message = args.message as string;
      const authorName = args.author_name as string | undefined;
      const authorEmail = args.author_email as string | undefined;

      if (authorName && authorEmail) {
        await g.addConfig("user.name", authorName, false, "local");
        await g.addConfig("user.email", authorEmail, false, "local");
      }

      const result = await g.commit(message);
      return `Committed: ${result.commit} — ${message}`;
    }

    case "git_push": {
      const g = git(args.repo_path as string);
      const remote = (args.remote as string) ?? "origin";
      const branch = args.branch as string | undefined;
      const setUpstream = (args.set_upstream as boolean) ?? false;

      const pushArgs: string[] = [remote];
      if (branch) pushArgs.push(branch);
      if (setUpstream) pushArgs.unshift("-u");

      await g.push(pushArgs);
      return `Pushed to ${remote}${branch ? `/${branch}` : ""}`;
    }

    case "git_pull": {
      const g = git(args.repo_path as string);
      const remote = (args.remote as string) ?? "origin";
      const branch = args.branch as string | undefined;
      const rebase = (args.rebase as boolean) ?? false;

      const pullArgs: string[] = [remote];
      if (branch) pullArgs.push(branch);
      if (rebase) pullArgs.push("--rebase");

      const result = await g.pull(pullArgs);
      return `Pulled ${result.summary.changes} changes, ${result.summary.insertions} insertions, ${result.summary.deletions} deletions`;
    }

    case "git_stash": {
      const g = git(args.repo_path as string);
      const action = args.action as string;
      const message = args.message as string | undefined;

      if (action === "save") {
        await g.stash(message ? ["push", "-m", message] : ["push"]);
        return `Stashed changes${message ? `: ${message}` : ""}`;
      }
      if (action === "pop") {
        await g.stash(["pop"]);
        return "Popped latest stash.";
      }
      if (action === "list") {
        const list = await g.stashList();
        return list.all.map((s, i) => `${i}: ${s.message}`).join("\n") || "No stashes.";
      }
      if (action === "drop") {
        await g.stash(["drop"]);
        return "Dropped latest stash.";
      }
      throw new Error(`Unknown stash action: ${action}`);
    }

    default:
      throw new Error(`Unknown tool: ${name}`);
  }
}

// ─── Server bootstrap ─────────────────────────────────────────────────────────

const server = new Server(
  { name: "git-mcp-server", version: "1.0.0" },
  { capabilities: { tools: {} } }
);

server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: TOOLS }));

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: args } = request.params;
  try {
    const result = await handleTool(name, (args ?? {}) as Record<string, unknown>);
    return { content: [{ type: "text", text: result }] };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return {
      content: [{ type: "text", text: `Error: ${message}` }],
      isError: true,
    };
  }
});

// ─── Process stability ────────────────────────────────────────────────────────

process.on("uncaughtException", (err) => {
  console.error("Uncaught exception:", err);
});

process.on("unhandledRejection", (reason) => {
  console.error("Unhandled rejection:", reason);
});

// ─── Start ────────────────────────────────────────────────────────────────────

console.error("git-mcp-server starting");
console.error("Allowed directories:");
ALLOWED_DIRS.forEach((d) => console.error(`  ${d}`));
console.error("Default directory:", ALLOWED_DIRS[0]);

try {
  const transport = new StdioServerTransport();
  await server.connect(transport);
  // Keep the process alive
  await new Promise(() => {});
} catch (err) {
  console.error("Fatal server error:", err);
  process.exit(1);
}