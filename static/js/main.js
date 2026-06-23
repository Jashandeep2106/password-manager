// modal utility functions
function openModal(modalId) {
    document.getElementById(modalId).classList.add('active');
}

function closeModal(modalId) {
    document.getElementById(modalId).classList.remove('active');
}

// load data into edit modal and open it
function openEditModal(id, service, username, password, category) {
    const form = document.getElementById('edit-form');
    form.action = `/credentials/edit/${id}`;
    
    document.getElementById('edit-service').value = service;
    document.getElementById('edit-username').value = username;
    document.getElementById('edit-password').value = password;
    document.getElementById('edit-category').value = category;
    
    openModal('edit-modal');
}

// close modals when clicking backdrop
window.onclick = function(event) {
    if (event.target.classList.contains('modal')) {
        event.target.classList.remove('active');
    }
}

// toggle plaintext/masked password visibility
function togglePasswordVisibility(id) {
    const pwdSpan = document.getElementById(`password-text-${id}`);
    const btn = event.target;
    
    if (pwdSpan.textContent === '••••••••') {
        pwdSpan.textContent = pwdSpan.getAttribute('data-pass');
        btn.textContent = 'Hide';
    } else {
        pwdSpan.textContent = '••••••••';
        btn.textContent = 'Show';
    }
}

// copy password with feedback & secure clear timer
function copyPasswordToClipboard(id, buttonElement) {
    const pwdSpan = document.getElementById(`password-text-${id}`);
    const password = pwdSpan.getAttribute('data-pass');
    
    navigator.clipboard.writeText(password).then(() => {
        const originalText = buttonElement.textContent;
        buttonElement.textContent = 'Copied!';
        buttonElement.style.backgroundColor = 'var(--color-primary)';
        buttonElement.style.color = '#ffffff';
        
        let badge = buttonElement.parentNode.querySelector('.copied-badge');
        if (!badge) {
            badge = document.createElement('span');
            badge.className = 'copied-badge';
            badge.textContent = 'Securely Copied';
            buttonElement.parentNode.appendChild(badge);
        }
        
        setTimeout(() => {
            buttonElement.textContent = originalText;
            buttonElement.style.backgroundColor = '';
            buttonElement.style.color = '';
            if (badge) badge.remove();
        }, 1500);
        
        // auto clear clipboard after 30s
        setTimeout(() => {
            navigator.clipboard.readText().then(clipText => {
                if (clipText === password) {
                    navigator.clipboard.writeText('');
                    console.log('Clipboard cleared for security.');
                }
            }).catch(() => {});
        }, 30000);
    }).catch(err => {
        console.error('Could not copy text: ', err);
    });
}

function copyGeneratedPassword() {
    const display = document.getElementById('gen-password-display');
    if (!display.value) return;
    
    navigator.clipboard.writeText(display.value).then(() => {
        const btn = event.target;
        const originalText = btn.textContent;
        btn.textContent = 'Copied!';
        btn.style.backgroundColor = 'var(--color-primary)';
        setTimeout(() => {
            btn.textContent = originalText;
            btn.style.backgroundColor = '';
        }, 1500);
    });
}

// fetch new secure password from api
function generatePasswordInline() {
    const length = document.getElementById('gen-length').value;
    const upper = document.getElementById('gen-upper').checked;
    const lower = document.getElementById('gen-lower').checked;
    const digits = document.getElementById('gen-digits').checked;
    const symbols = document.getElementById('gen-symbols').checked;
    
    const url = `/api/generate-password?length=${length}&upper=${upper}&lower=${lower}&digits=${digits}&symbols=${symbols}`;
    
    fetch(url)
        .then(response => response.json())
        .then(data => {
            if (data.password) {
                document.getElementById('gen-password-display').value = data.password;
            }
        })
        .catch(err => console.error('Error generating password:', err));
}

function generatePasswordForField(fieldId) {
    const url = `/api/generate-password?length=16&upper=true&lower=true&digits=true&symbols=true`;
    
    fetch(url)
        .then(response => response.json())
        .then(data => {
            if (data.password) {
                document.getElementById(fieldId).value = data.password;
            }
        })
        .catch(err => console.error('Error generating password:', err));
}

let currentCategory = 'all';
function filterCategory(category) {
    currentCategory = category;
    
    document.querySelectorAll('.cat-list li').forEach(el => el.classList.remove('active'));
    document.getElementById(`cat-${category.toLowerCase()}`).classList.add('active');
    
    applyFilters();
}

let searchQuery = '';
function searchVault(query) {
    searchQuery = query.toLowerCase().trim();
    applyFilters();
}

// apply search + category filters to vault cards
function applyFilters() {
    const cards = document.querySelectorAll('.cred-card');
    let visibleCount = 0;
    
    cards.forEach(card => {
        const cat = card.getAttribute('data-category');
        const service = card.getAttribute('data-service').toLowerCase();
        const user = card.getAttribute('data-username').toLowerCase();
        
        const matchesCategory = (currentCategory === 'all' || cat === currentCategory);
        const matchesSearch = (!searchQuery || service.includes(searchQuery) || user.includes(searchQuery));
        
        if (matchesCategory && matchesSearch) {
            card.style.display = 'flex';
            visibleCount++;
        } else {
            card.style.display = 'none';
        }
    });
    
    document.getElementById('visible-count').textContent = visibleCount;
    
    const emptyState = document.getElementById('empty-state');
    if (emptyState) {
        if (visibleCount === 0) {
            emptyState.style.display = 'block';
        } else {
            emptyState.style.display = 'none';
        }
    }
}

// compute category counts for sidebar
function updateCategoryCounts() {
    const cards = document.querySelectorAll('.cred-card');
    const counts = {
        all: cards.length,
        work: 0,
        personal: 0,
        finance: 0,
        social: 0,
        other: 0
    };
    
    cards.forEach(card => {
        const cat = card.getAttribute('data-category').toLowerCase();
        if (counts.hasOwnProperty(cat)) {
            counts[cat]++;
        } else {
            counts.other++;
        }
    });
    
    for (const [cat, count] of Object.entries(counts)) {
        const el = document.getElementById(`count-${cat}`);
        if (el) el.textContent = count;
    }
    
    document.getElementById('visible-count').textContent = cards.length;
}

// inactivity auto-logout (15m)
let idleTime = 0;
function timerIncrement() {
    idleTime++;
    if (idleTime >= 15) {
        window.location.href = "/logout";
    }
}

document.addEventListener('DOMContentLoaded', () => {
    if (document.getElementById('vault-grid')) {
        updateCategoryCounts();
        
        document.onmousemove = () => idleTime = 0;
        document.onkeypress = () => idleTime = 0;
        document.onclick = () => idleTime = 0;
        document.onscroll = () => idleTime = 0;
        
        setInterval(timerIncrement, 60000);
    }
});

function showTamperAlert() {
    alert("Security Violation: This credential has been tampered with or modified in the database. Copy and edit actions are blocked for your safety.");
}

let deleteTimeouts = {};

// confirm delete state handler (double click verification)
function triggerDeleteConfirm(id) {
    const btn = document.getElementById(`delete-btn-${id}`);
    if (!btn) return;
    
    if (btn.classList.contains('confirm-state')) {
        const form = document.getElementById("delete-form");
        form.action = `/credentials/delete/${id}`;
        form.submit();
        
        if (deleteTimeouts[id]) {
            clearTimeout(deleteTimeouts[id]);
            delete deleteTimeouts[id];
        }
    } else {
        btn.classList.add('confirm-state');
        btn.textContent = 'Confirm Delete?';
        btn.style.backgroundColor = '#DC2626';
        
        deleteTimeouts[id] = setTimeout(() => {
            btn.classList.remove('confirm-state');
            btn.textContent = 'Delete';
            btn.style.backgroundColor = '';
            delete deleteTimeouts[id];
        }, 3000);
    }
}
