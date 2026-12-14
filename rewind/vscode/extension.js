'use strict';

const vscode = require('vscode');

class RewindAdapterFactory {
   createDebugAdapterDescriptor(session) {
      const cfg = session.configuration || {};
      const viewer = cfg.viewerPath || 'valgrind-rewind';
      if (cfg.sshHost && cfg.sshHost.trim().length > 0) {
         const extra = Array.isArray(cfg.sshArgs) ? cfg.sshArgs : [];
         return new vscode.DebugAdapterExecutable(
            'ssh',
            [...extra, cfg.sshHost.trim(), viewer, '--dap']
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
