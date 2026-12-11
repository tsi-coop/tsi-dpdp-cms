// Read-only console for the AUDITOR role.
// The server refuses every change from an Auditor (the role has only read permissions). This script makes the
// console match: it shows a read-only notice and hides the controls that would change something, including
// controls drawn later (table rows, modals). Controls that only open, view, filter or download stay.
(function () {
    if (localStorage.getItem('role') !== 'AUDITOR') return;

    // Labels of controls that change something. Matched against the start of a button's or link's text.
    const WRITE = [
        /^\+?\s*create new policy/, /^\+?\s*add\b/, /^edit$/, /^delete$/, /^publish/, /^review ropa/,
        /^report breach/, /^save/, /^record that the board/,
        /^run compliance check/, /^start engine/, /^place hold/, /^release$/, /^retry$/, /^raise purges/,
        /^assign$/, /^close purpose/, /^finish closing/, /^reopen/, /^close \d/,
        /^update/, /^approve/, /^activate/, /^deactivate/,
        /^recovery key/, /^remove$/, /^sign & issue/, /^sign and issue/, /^initiate export/,
        /^set up widget/, /^activate own banner/,
    ];
    const norm = s => (s || '').replace(/\s+/g, ' ').trim().toLowerCase();
    const isWrite = el => el.hasAttribute('data-write') || WRITE.some(r => r.test(norm(el.textContent)));

    function sweep(root) {
        (root.querySelectorAll ? root : document).querySelectorAll('button, a[role=button], a.btn, input[type=submit]').forEach(el => {
            if (el.dataset.auditorChecked) return;
            el.dataset.auditorChecked = '1';
            const label = el.tagName === 'INPUT' ? { textContent: el.value, hasAttribute: n => el.hasAttribute(n) } : el;
            if (isWrite(label)) { el.style.display = 'none'; el.setAttribute('aria-hidden', 'true'); }
        });
    }

    function notice() {
        if (document.getElementById('auditor-notice')) return;
        const n = document.createElement('div');
        n.id = 'auditor-notice';
        n.setAttribute('role', 'status');
        // Fixed, so it does not take part in the page's own layout (the body is a flex row on most pages).
        n.style.cssText = 'position:fixed;bottom:12px;left:50%;transform:translateX(-50%);z-index:3000;background:#fef9c3;border:1px solid #fde047;color:#713f12;font-size:12px;padding:6px 14px;border-radius:999px;box-shadow:0 2px 8px rgba(0,0,0,.12);pointer-events:none';
        n.textContent = 'Read-only access. You are signed in as an Auditor: you can view everything, but not change anything.';
        document.body.appendChild(n);
    }

    function start() {
        notice();
        sweep(document);
        // Rows, modals and wizard steps are drawn after load. Re-check text changes too, as some buttons are relabelled.
        new MutationObserver(muts => {
            for (const m of muts) {
                if (m.type === 'characterData' || m.type === 'childList') {
                    const t = m.target.nodeType === 1 ? m.target : m.target.parentElement;
                    const b = t && t.closest && t.closest('button, a');
                    if (b) delete b.dataset.auditorChecked;
                }
            }
            sweep(document);
        }).observe(document.body, { childList: true, subtree: true, characterData: true });
    }

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
    else start();
})();
