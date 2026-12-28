let currentRole = 'patient';
let authMode = 'login';
let loggedInUser = null;
let privacyMaskOn = true;
let lockoutTimeLeft = 0;
let lockoutInterval = null;
let sessionTimerInterval = null;
let sessionSecondsRemaining = 300;

const roleConfig = {
    patient: {
        title: "Patient Login",
        regTitle: "Patient Registration",
        badge: "Module 1",
        headerTitle: "Patient Case Tracker & Consent Portal",
        headerSub: "Submit organ requests, upload medical reports, and track verification progress",
        badgeClass: "bg-primary"
    },
    admin: {
        title: "Doctor & Govt Authority Login",
        regTitle: "Doctor / Authority Registration",
        badge: "Module 2",
        headerTitle: "Clinical Verification & Clearance Workspace",
        headerSub: "Review medical necessity, assign triage priority, and issue legal clearance certificates",
        badgeClass: "bg-secondary"
    },
    hospital: {
        title: "Hospital Staff Login",
        regTitle: "Hospital Staff Registration",
        badge: "Module 3",
        headerTitle: "Hospital Organ Inventory Console",
        headerSub: "Manage donor stock, register availability, and verify blood group compatibility",
        badgeClass: "bg-success"
    }
};

function sanitizeInput(str) {
    if (!str) return '';
    return String(str).replace(/[&<>"']/g, m => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;'
    }[m]));
}

function togglePrivacyMask() {
    privacyMaskOn = !privacyMaskOn;
    const btn = document.getElementById('privacyToggleBtn');
    if (btn) {
        btn.innerHTML = privacyMaskOn
            ? '<i class="fa-solid fa-eye-slash me-1"></i>PHI Masked'
            : '<i class="fa-solid fa-eye me-1"></i>PHI Visible';
        btn.className = privacyMaskOn ? 'btn btn-outline-warning btn-sm' : 'btn btn-warning btn-sm';
    }
    document.querySelectorAll('.phi-sensitive').forEach(el => {
        el.classList.toggle('phi-blurred', privacyMaskOn);
    });
}

function showDashboardToast(message, type = 'success') {
    const toastEl = document.getElementById('dashboardToast');
    const msgEl = document.getElementById('dashboardToastMsg');
    toastEl.className = `alert alert-${type} alert-dismissible fade show shadow-sm`;
    msgEl.innerText = message;
    toastEl.classList.remove('d-none');
    setTimeout(() => toastEl.classList.add('d-none'), 4500);
}

function showAlert(msg, type = 'danger') {
    const alertBox = document.getElementById('authAlert');
    alertBox.className = `alert alert-${type} fw-bold`;
    alertBox.innerText = msg;
    alertBox.classList.remove('d-none');
}

function hideAlert() {
    document.getElementById('authAlert').classList.add('d-none');
}

function switchAuthMode(mode) {
    authMode = mode;
    const loginForm = document.getElementById('loginForm');
    const regForm = document.getElementById('registerForm');
    const config = roleConfig[currentRole];
    hideAlert();

    if (mode === 'register') {
        loginForm.classList.add('d-none');
        regForm.classList.remove('d-none');
        document.getElementById('loginHeaderTitle').innerHTML = `<i class="fa-solid fa-user-plus me-2 text-primary"></i>${config.regTitle}`;
    } else {
        regForm.classList.add('d-none');
        loginForm.classList.remove('d-none');
        document.getElementById('loginHeaderTitle').innerHTML = `<i class="fa-solid fa-right-to-bracket me-2 text-primary"></i>${config.title}`;
        generateCaptcha();
    }
}

async function generateCaptcha() {
    try {
        const res = await fetch('/api/captcha');
        const data = await res.json();
        document.getElementById('captchaQuestion').innerText = data.question;
        document.getElementById('captchaAnswer').value = '';
    } catch {
        document.getElementById('captchaQuestion').innerText = "Error loading";
    }
}

function togglePasswordVisibility(inputId, iconId) {
    const pwdInput = document.getElementById(inputId);
    const pwdIcon = document.getElementById(iconId);
    if (pwdInput.type === 'password') {
        pwdInput.type = 'text';
        pwdIcon.className = 'fa-solid fa-eye-slash';
    } else {
        pwdInput.type = 'password';
        pwdIcon.className = 'fa-solid fa-eye';
    }
}

function selectRole(roleKey) {
    currentRole = roleKey;
    document.querySelectorAll('.role-card').forEach(card => card.classList.remove('selected'));
    document.getElementById(`card-${roleKey}`).classList.add('selected');

    const config = roleConfig[roleKey];
    document.getElementById('loginHeaderRole').innerText = config.badge;
    document.getElementById('loginHeaderRole').className = `badge ${config.badgeClass}`;
    switchAuthMode(authMode);
}

function triggerLockout(seconds) {
    lockoutTimeLeft = seconds;
    document.getElementById('lockoutAlert').classList.remove('d-none');
    document.getElementById('loginSubmitBtn').disabled = true;
    document.getElementById('lockoutTimer').innerText = lockoutTimeLeft;
    hideAlert();

    clearInterval(lockoutInterval);
    lockoutInterval = setInterval(() => {
        lockoutTimeLeft--;
        document.getElementById('lockoutTimer').innerText = lockoutTimeLeft;
        if (lockoutTimeLeft <= 0) {
            clearInterval(lockoutInterval);
            document.getElementById('lockoutAlert').classList.add('d-none');
            document.getElementById('loginSubmitBtn').disabled = false;
        }
    }, 1000);
}

async function handleRegisterSubmit(e) {
    e.preventDefault();
    const payload = {
        username: document.getElementById('regUsername').value.trim(),
        password: document.getElementById('regPassword').value,
        role: currentRole
    };

    try {
        const res = await fetch('/api/register', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });
        const data = await res.json();
        if (!res.ok) {
            showAlert(data.error || "Registration failed.", 'danger');
            return;
        }
        document.getElementById('registerForm').reset();
        switchAuthMode('login');
        showAlert(data.message, 'success');
    } catch {
        showAlert("Server connection error. Make sure Flask is running.", 'danger');
    }
}

async function handleLoginSubmit(e) {
    e.preventDefault();
    const payload = {
        username: document.getElementById('authUsername').value.trim(),
        password: document.getElementById('authPassword').value,
        captcha: document.getElementById('captchaAnswer').value.trim(),
        role: currentRole
    };

    try {
        const res = await fetch('/api/login', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });
        const data = await res.json();

        if (!res.ok) {
            if (data.locked_seconds) {
                triggerLockout(data.locked_seconds);
            } else {
                showAlert(data.error || "Login failed", 'danger');
            }
            generateCaptcha();
            return;
        }

        loggedInUser = { username: data.username, role: data.role };
        enterPortal(data.username, data.role);
    } catch {
        showAlert("Server connection error. Make sure Flask is running.", 'danger');
    }
}

function enterPortal(username, role) {
    document.getElementById('authScreen').classList.add('d-none');
    document.getElementById('portalScreen').classList.remove('d-none');

    document.getElementById('loggedUserRole').innerText = `${username.toUpperCase()} (${roleConfig[role].badge})`;
    document.getElementById('userBadge').classList.remove('d-none');
    document.getElementById('sessionTimerBadge').classList.remove('d-none');
    document.getElementById('privacyToggleBtn').classList.remove('d-none');
    document.getElementById('logoutBtn').classList.remove('d-none');

    document.getElementById('portalHeaderTitle').innerText = roleConfig[role].headerTitle;
    document.getElementById('portalHeaderSubtitle').innerText = roleConfig[role].headerSub;

    document.querySelectorAll('.portal-module').forEach(mod => mod.classList.add('d-none'));
    if (role === 'patient') document.getElementById('module1_patient').classList.remove('d-none');
    if (role === 'admin') document.getElementById('module2_admin').classList.remove('d-none');
    if (role === 'hospital') document.getElementById('module3_hospital').classList.remove('d-none');

    // Audit panel is restricted strictly to admin/compliance role
    const auditPanel = document.getElementById('auditTrailSection');
    if (auditPanel) {
        auditPanel.classList.toggle('d-none', role !== 'admin');
    }

    startSessionTimer();
    renderAll();
}

function startSessionTimer() {
    clearInterval(sessionTimerInterval);
    sessionSecondsRemaining = 300;
    sessionTimerInterval = setInterval(() => {
        sessionSecondsRemaining--;
        const mins = String(Math.floor(sessionSecondsRemaining / 60)).padStart(2, '0');
        const secs = String(sessionSecondsRemaining % 60).padStart(2, '0');
        document.getElementById('sessionTimerText').innerText = `${mins}:${secs}`;
        if (sessionSecondsRemaining <= 0) {
            clearInterval(sessionTimerInterval);
            handleLogout();
            showAlert("Security Notice: Session expired due to inactivity. Please re-authenticate.", 'warning');
        }
    }, 1000);
}

document.addEventListener('mousemove', () => { if (loggedInUser) sessionSecondsRemaining = 300; });
document.addEventListener('keypress', () => { if (loggedInUser) sessionSecondsRemaining = 300; });

async function handleLogout() {
    await fetch('/api/logout', { method: 'POST' });
    loggedInUser = null;
    clearInterval(sessionTimerInterval);
    document.getElementById('authScreen').classList.remove('d-none');
    document.getElementById('portalScreen').classList.add('d-none');
    document.getElementById('userBadge').classList.add('d-none');
    document.getElementById('sessionTimerBadge').classList.add('d-none');
    document.getElementById('privacyToggleBtn').classList.add('d-none');
    document.getElementById('logoutBtn').classList.add('d-none');
    document.getElementById('authUsername').value = "";
    document.getElementById('authPassword').value = "";
    generateCaptcha();
    hideAlert();
}

async function renderAll() {
    if (!loggedInUser) return;
    if (loggedInUser.role === 'patient') {
        await loadRequests();
    } else if (loggedInUser.role === 'admin') {
        await Promise.all([loadRequests(), loadInventory(), loadAuditLogs()]);
    } else if (loggedInUser.role === 'hospital') {
        await loadInventory();
    }
}

async function loadRequests() {
    const res = await fetch('/api/requests');
    if (!res.ok) return;
    const requests = await res.json();
    const maskClass = privacyMaskOn ? 'phi-sensitive phi-blurred' : 'phi-sensitive';

    const pBody = document.getElementById("patientTableBody");
    if (pBody) {
        pBody.innerHTML = requests.length ? requests.map(r => `
            <tr>
                <td><strong>REQ-${r.id}</strong></td>
                <td class="${maskClass}">${sanitizeInput(r.patient_name)}</td>
                <td><span class="badge bg-secondary">${sanitizeInput(r.organ)}</span></td>
                <td><span class="badge bg-danger">${sanitizeInput(r.blood_group)}</span></td>
                <td>
                    <span class="badge ${r.priority === 'EMERGENCY' ? 'badge-priority-emergency' : r.priority === 'HIGH' ? 'badge-priority-high' : 'badge-priority-normal'}">
                        ${r.priority}
                    </span>
                </td>
                <td>
                    ${r.govt_status === 'APPROVED_GOVT' ? `<span class="badge bg-success"><i class="fa-solid fa-circle-check me-1"></i>Approved</span>` :
                      r.govt_status === 'PENDING_GOVT' ? `<span class="badge bg-warning text-dark"><i class="fa-solid fa-clock me-1"></i>Pending Govt</span>` :
                      `<span class="badge bg-info text-dark">Pending Doctor</span>`}
                </td>
                <td>
                    ${r.report_filename ? `<a class="btn btn-sm btn-outline-primary" href="/api/requests/${r.id}/report"><i class="fa-solid fa-download"></i></a>` : `<span class="text-muted small">—</span>`}
                </td>
            </tr>
        `).join('') : `<tr><td colspan="7" class="text-center text-muted py-4">No requests submitted yet.</td></tr>`;
    }

    const aBody = document.getElementById("adminTableBody");
    if (aBody) {
        aBody.innerHTML = requests.map(r => `
            <tr>
                <td><strong>REQ-${r.id}</strong></td>
                <td>
                    <div class="fw-bold ${maskClass}">${sanitizeInput(r.patient_name)}</div>
                    <small class="text-muted ${maskClass}">${sanitizeInput(r.medical_history)}</small>
                    ${r.report_filename ? `<div><a class="small" href="/api/requests/${r.id}/report"><i class="fa-solid fa-paperclip me-1"></i>Download Report</a></div>` : ''}
                </td>
                <td>
                    <span class="badge bg-secondary">${sanitizeInput(r.organ)}</span>
                    <span class="badge bg-danger">${sanitizeInput(r.blood_group)}</span>
                </td>
                <td>
                    ${!r.doctor_verified ? `
                        <div class="d-flex flex-column gap-1">
                            <select id="priority_${r.id}" class="form-select form-select-sm">
                                <option value="NORMAL">Normal</option>
                                <option value="HIGH">High</option>
                                <option value="EMERGENCY">Emergency</option>
                            </select>
                            <input type="text" id="notes_${r.id}" class="form-control form-control-sm" placeholder="Verification note">
                            <button class="btn btn-sm btn-success" onclick="verifyDoctor(${r.id})">Verify</button>
                        </div>
                    ` : `<span class="badge bg-success"><i class="fa-solid fa-user-doctor me-1"></i>Verified (${r.priority})</span>${r.doctor_notes ? `<div class="small text-muted mt-1">${sanitizeInput(r.doctor_notes)}</div>` : ''}`}
                </td>
                <td>
                    ${r.govt_status === 'APPROVED_GOVT' ? `
                        <span class="badge bg-primary"><i class="fa-solid fa-file-contract me-1"></i>${sanitizeInput(r.cert_no)}</span>
                    ` : r.doctor_verified ? `
                        <div class="d-flex gap-1">
                            <input type="text" id="cert_${r.id}" class="form-control form-control-sm" placeholder="Cert No." style="width: 120px;">
                            <button class="btn btn-sm btn-primary" onclick="approveGovt(${r.id})">Grant Cert</button>
                        </div>
                    ` : `<span class="text-muted small">Awaiting Doctor Verification</span>`}
                </td>
                <td>
                    ${r.govt_status === 'APPROVED_GOVT' ? `
                        <button class="btn btn-sm btn-outline-success" onclick="showDashboardToast('Clearance Certificate (${sanitizeInput(r.cert_no)}) verified for REQ-${r.id}.', 'success')">
                            <i class="fa-solid fa-certificate me-1"></i>View Clearance
                        </button>
                    ` : `<span class="text-muted small">In Process</span>`}
                </td>
            </tr>
        `).join('');
    }
}

async function loadInventory() {
    const res = await fetch('/api/inventory');
    if (!res.ok) return;
    const inventory = await res.json();
    const tbody = document.getElementById("inventoryTableBody");
    if (!tbody) return;

    tbody.innerHTML = inventory.map(item => `
        <tr>
            <td><strong>${sanitizeInput(item.id)}</strong></td>
            <td><span class="badge bg-secondary">${sanitizeInput(item.organ)}</span></td>
            <td><span class="badge bg-danger">${sanitizeInput(item.blood_group)}</span></td>
            <td>${sanitizeInput(item.hospital_name)}</td>
            <td>${sanitizeInput(item.donor_source)}</td>
            <td>
                ${item.available ? `<span class="badge bg-success">Available</span>` : `<span class="badge bg-secondary">Allocated</span>`}
            </td>
        </tr>
    `).join('');
}

async function loadAuditLogs() {
    const res = await fetch('/api/audit-logs');
    if (!res.ok) return;
    const logs = await res.json();
    const tbody = document.getElementById('auditLogsBody');
    if (!tbody) return;

    tbody.innerHTML = logs.map(log => `
        <tr>
            <td>${sanitizeInput(log.timestamp)}</td>
            <td><strong>${sanitizeInput(log.attempted_user)}</strong></td>
            <td><span class="badge bg-secondary">${sanitizeInput(log.module_targeted)}</span></td>
            <td><code>${sanitizeInput(log.ip_address)}</code></td>
            <td>
                <span class="badge ${log.status.includes('SUCCESSFUL') || log.status.includes('CREATED') || log.status.includes('APPROVED') || log.status.includes('VERIFIED') || log.status.includes('REGISTERED') ? 'bg-success' : log.status.includes('FAILED') ? 'bg-danger' : 'bg-info text-dark'}">
                    ${sanitizeInput(log.status)}
                </span>
            </td>
        </tr>
    `).join('');
}

async function handlePatientSubmit(e) {
    e.preventDefault();
    const formData = new FormData();
    formData.append("name", document.getElementById("p_name").value.trim());
    formData.append("organ", document.getElementById("p_organ").value);
    formData.append("blood", document.getElementById("p_blood").value);
    formData.append("history", document.getElementById("p_history").value.trim());
    const fileInput = document.getElementById("p_report");
    if (fileInput.files.length > 0) {
        formData.append("report", fileInput.files[0]);
    }

    const res = await fetch('/api/requests', {
        method: 'POST',
        body: formData
    });
    const data = await res.json();
    if (res.ok) {
        document.getElementById("patientRequestForm").reset();
        showDashboardToast(data.message, 'success');
        loadRequests();
    } else {
        showDashboardToast(data.error || 'Error submitting request', 'danger');
    }
}

async function verifyDoctor(id) {
    const priority = document.getElementById(`priority_${id}`).value;
    const notes = document.getElementById(`notes_${id}`).value.trim();
    const res = await fetch(`/api/requests/${id}/verify`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ priority, notes })
    });
    const data = await res.json();
    if (res.ok) {
        showDashboardToast(data.message, 'info');
        loadRequests();
        loadAuditLogs();
    }
}

async function approveGovt(id) {
    const cert_no = document.getElementById(`cert_${id}`).value;
    const res = await fetch(`/api/requests/${id}/approve`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ cert_no })
    });
    const data = await res.json();
    if (res.ok) {
        showDashboardToast(data.message, 'success');
        loadRequests();
        loadAuditLogs();
    }
}

async function handleInventorySubmit(e) {
    e.preventDefault();
    const payload = {
        organ: document.getElementById("h_organ").value,
        blood: document.getElementById("h_blood").value,
        hospital: document.getElementById("h_hospital").value,
        donor: document.getElementById("h_donor").value
    };
    const res = await fetch('/api/inventory', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
    });
    const data = await res.json();
    if (res.ok) {
        document.getElementById("hospitalInventoryForm").reset();
        showDashboardToast(data.message, 'success');
        loadInventory();
    }
}

document.addEventListener("DOMContentLoaded", () => {
    selectRole('patient');
});
