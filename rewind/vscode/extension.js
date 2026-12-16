'use strict';

const vscode = require('vscode');

class RewindAdapterFactory {
   createDebugAdapterDescriptor(session) {
      const cfg = session.configuration || {};
      const viewer = cfg.viewerPath || 'valgrind-rewind';
      if (cfg.sshHost && cfg.sshHost.trim().length > 0) {
         const extra = Array.isArray(cfg.sshArgs) ? cfg.sshArgs : [];
         /* Run via login shell so zopen/PATH (valgrind-rewind) is loaded on z/OS */
         const qViewer = viewer.replace(/'/g, "'\\''");
         const remoteCmd = `bash -lc 'exec '\''${qViewer}'\'' --dap' 2>/dev/null || sh -lc 'exec '\''${qViewer}'\'' --dap'`;
         return new vscode.DebugAdapterExecutable(
            'ssh',
            [...extra, cfg.sshHost.trim(), remoteCmd]
         );
      }
      return new vscode.DebugAdapterExecutable(viewer, ['--dap']);
   }
}

function activate(context) {
   context.subscriptions.push(
      vscode.debug.registerDebugAdapterDescriptorFactory(
         'valgrind-rewind',
         new RewindAdapterFactory()
      )
   );
}

function deactivate() {}

module.exports = { activate, deactivate };
