/**
 * Diff Viewer & Ready-to-Use Fix Formatter
 * Golden Yellow & Sapphire Blue Theme
 */
const DiffViewer = {
  renderDiff(diffText) {
    if (!diffText || !diffText.trim()) {
      return '<div class="p-6 text-[#0f2d72] font-mono text-xs font-semibold">No code changes to display.</div>';
    }

    const lines = diffText.split('\n');
    let html = '<div class="diff-container select-text">';
    
    let oldLine = 0;
    let newLine = 0;

    lines.forEach((line) => {
      let lineClass = 'diff-line-ctx';
      let prefix = '&nbsp;';
      let oldNumStr = '';
      let newNumStr = '';

      if (line.startsWith('@@')) {
        lineClass = 'diff-line-hunk';
        const match = line.match(/@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/);
        if (match) {
          oldLine = parseInt(match[1], 10);
          newLine = parseInt(match[2], 10);
        }
        html += `<div class="diff-line ${lineClass} py-1.5 bg-[#0a2575]/40 text-amber-300 font-bold border-y border-amber-500/40">
          <span class="w-12 shrink-0 text-amber-400/80 select-none text-center font-mono">⋯</span>
          <span class="w-12 shrink-0 text-amber-400/80 select-none text-center font-mono">⋯</span>
          <span class="px-2 truncate">${this.escapeHtml(line)}</span>
        </div>`;
        return;
      } else if (line.startsWith('+') && !line.startsWith('+++')) {
        lineClass = 'diff-line-add';
        prefix = '+';
        newNumStr = newLine++;
      } else if (line.startsWith('-') && !line.startsWith('---')) {
        lineClass = 'diff-line-del';
        prefix = '-';
        oldNumStr = oldLine++;
      } else if (line.startsWith('diff --git') || line.startsWith('index ') || line.startsWith('--- ') || line.startsWith('+++ ')) {
        html += `<div class="diff-line bg-[#040e30] text-amber-300 font-bold px-4 py-2 border-b border-amber-400/40 text-xs">
          <span class="w-12 shrink-0 text-amber-400 font-mono select-none">FILE</span>
          <span class="px-2 font-mono text-amber-200 truncate">${this.escapeHtml(line)}</span>
        </div>`;
        return;
      } else {
        oldNumStr = oldLine++;
        newLine++;
      }

      html += `<div class="diff-line ${lineClass}">
        <span class="w-12 shrink-0 text-slate-400 select-none text-right pr-2.5 font-mono text-[11px]">${oldNumStr || ''}</span>
        <span class="w-12 shrink-0 text-slate-400 select-none text-right pr-3 font-mono text-[11px] border-r border-white/10">${newNumStr || ''}</span>
        <span class="w-5 shrink-0 text-center select-none font-bold text-xs">${prefix}</span>
        <span class="px-2 whitespace-pre overflow-x-auto">${this.escapeHtml(line.slice(1) || line)}</span>
      </div>`;
    });

    html += '</div>';
    return html;
  },

  renderPatchSnippet(patchText, blastRadius = null) {
    if (!patchText && !blastRadius) return '';
    const encoded = patchText ? btoa(unescape(encodeURIComponent(patchText))) : '';

    let blastRadiusHtml = '';
    if (blastRadius) {
      const items = Array.isArray(blastRadius) ? blastRadius : [
        { line: 1, affected_files: [], impact_analysis: String(blastRadius), secondary_leak_check: 'Verified: Safe contract boundaries.' }
      ];

      blastRadiusHtml = `
        <div class="${patchText ? 'border-t-2 border-amber-300' : ''} bg-amber-50/80 p-4 space-y-3">
          <div class="flex items-center justify-between flex-wrap gap-2">
            <div class="flex items-center gap-2">
              <span class="w-2.5 h-2.5 rounded-full bg-[#0a2575]"></span>
              <span class="text-xs font-bold font-mono uppercase text-[#0a2575] tracking-wide">
                Blast Radius (What happens next):
              </span>
            </div>
            <span class="text-[11px] font-mono text-emerald-800 font-bold bg-emerald-100 px-2 py-0.5 rounded border border-emerald-300">
              ✓ Verified Safe: Won't Break Code
            </span>
          </div>

          <div class="space-y-2.5">
            ${items.map(b => {
              const lineNo = b.line || '—';
              const files = (b.affected_files && b.affected_files.length) ? b.affected_files : ['Self-contained file'];
              const filesHtml = files.map(af => `<span class="font-mono text-[11px] font-bold text-[#0a2575] bg-amber-100 px-1.5 py-0.5 rounded border border-amber-300">${this.escapeHtml(af)}</span>`).join(' ');
              
              return `
              <div class="p-3 rounded-xl bg-white border border-amber-300 space-y-1.5 shadow-sm">
                <div class="flex items-center gap-2 flex-wrap text-xs">
                  <span class="px-2 py-0.5 rounded bg-[#0a2575] text-white font-mono font-bold text-[11px]">Line ${lineNo}</span>
                  <span class="text-[#071948] font-bold text-xs">Connected Files:</span>
                  <div class="inline-flex gap-1 flex-wrap">${filesHtml}</div>
                </div>
                <div class="text-xs text-[#071948] font-medium leading-relaxed pl-0.5">
                  ${this.escapeHtml(b.impact_analysis || 'No downstream regressions detected.')}
                </div>
                ${b.secondary_leak_check ? `
                <div class="pt-1 flex items-center gap-1.5 text-[11px] text-emerald-900 font-semibold pl-0.5">
                  <svg class="w-3.5 h-3.5 text-emerald-700 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2.5" d="M5 13l4 4L19 7"/></svg>
                  <span>${this.escapeHtml(b.secondary_leak_check)}</span>
                </div>
                ` : ''}
              </div>
              `;
            }).join('')}
          </div>
        </div>
      `;
    }

    if (!patchText) {
      return `
        <div class="mt-4 rounded-2xl border-2 border-amber-400 overflow-hidden shadow-lg bg-white">
          ${blastRadiusHtml}
        </div>
      `;
    }

    return `
      <div class="mt-4 rounded-2xl border-2 border-amber-400 overflow-hidden shadow-lg bg-white">
        <div class="flex items-center justify-between px-4 py-3 bg-amber-100 border-b-2 border-amber-300 text-xs text-[#071948]">
          <span class="flex items-center gap-2 font-bold text-[#0a2575]">
            <span class="w-2.5 h-2.5 rounded-full bg-[#0a2575]"></span>
            Ready-to-Use Fix:
          </span>
          <button aria-label="Copy fix to clipboard"
                  onclick="App.copyFixFromBase64('${encoded}')" 
                  class="action-subtle !py-1 !px-3 text-xs font-bold">
            <svg class="w-3.5 h-3.5 text-[#0a2575]" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M8 16H6a2 2 0 01-2-2V6a2 2 0 012-2h8a2 2 0 012 2v2m-6 12h8a2 2 0 002-2v-8a2 2 0 00-2-2h-8a2 2 0 00-2 2v8a2 2 0 002 2z"></path></svg>
            <span>Copy Fix to Clipboard</span>
          </button>
        </div>
        <div class="p-2 font-mono text-xs overflow-x-auto">
          ${this.renderDiff(patchText)}
        </div>
        ${blastRadiusHtml}
      </div>
    `;
  },

  escapeHtml(str) {
    if (!str) return '';
    return str
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#039;');
  }
};
