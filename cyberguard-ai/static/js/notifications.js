/* â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•
   CyberGuard AI â€” NotificaÃ§Ãµes de alto risco
   â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â•â• */

(function () {
    'use strict';

    function createToast(message, type) {
        const toast = document.createElement('div');
        toast.className = 'risk-toast risk-toast--' + type;
        toast.innerHTML = '<i class="bx bxs-error-circle"></i><span>' + message + '</span>';
        document.body.appendChild(toast);
        requestAnimationFrame(() => toast.classList.add('risk-toast--show'));
        setTimeout(() => {
            toast.classList.remove('risk-toast--show');
            setTimeout(() => toast.remove(), 400);
        }, 5000);
    }

    function injectToastStyles() {
        if (document.getElementById('risk-toast-styles')) return;
        const style = document.createElement('style');
        style.id = 'risk-toast-styles';
        style.textContent = `
            .risk-toast {
                position: fixed; bottom: 24px; right: 24px; z-index: 9999;
                display: flex; align-items: center; gap: 10px;
                padding: 14px 20px; border-radius: 10px; max-width: 360px;
                font-size: 14px; font-weight: 500; box-shadow: 0 8px 24px rgba(0,0,0,.35);
                opacity: 0; transform: translateY(20px); transition: opacity .3s, transform .3s;
            }
            .risk-toast--show { opacity: 1; transform: translateY(0); }
            .risk-toast--high { background: #7f1d1d; color: #fca5a5; border: 1px solid #ef4444; }
            .risk-toast--medium { background: #78350f; color: #fcd34d; border: 1px solid #f59e0b; }
            .risk-toast i { font-size: 20px; flex-shrink: 0; }
        `;
        document.head.appendChild(style);
    }

    window.notifyRisk = function (riskLevel, label) {
        injectToastStyles();
        if (riskLevel === 'high') {
            createToast('\u26a0\ufe0f Risco elevado detetado: ' + (label || 'anÃ¡lise'), 'high');
        } else if (riskLevel === 'medium') {
            createToast('\u26a0 Requer atenÃ§Ã£o: ' + (label || 'anÃ¡lise'), 'medium');
        }
    };
}());
