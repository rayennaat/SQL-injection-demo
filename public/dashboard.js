const stored = sessionStorage.getItem('user');
if (!stored) {
  window.location.href = '/';
}

const user = JSON.parse(stored);
const wasInjected = sessionStorage.getItem('injected') === 'true';

function set(id, val) {
  const el = document.getElementById(id);
  if (el) el.textContent = val;
}

function initials(name) {
  return name.split(' ').map(w => w[0]).join('').toUpperCase().slice(0, 2);
}

function daysSince(dateStr) {
  const d = new Date(dateStr);
  const now = new Date();
  return Math.floor((now - d) / 86400000);
}

function roleClass(role) {
  if (role === 'Administrator') return 'role-admin';
  if (role === 'Manager')       return 'role-mgr';
  return 'role-user';
}

// Populate profile
document.getElementById('avatarEl').textContent     = initials(user.fullname);
document.getElementById('headerName').textContent   = user.fullname;
set('nameEl',     user.fullname);
set('usernameEl', user.username);
set('emailEl',    user.email);
set('deptEl',     user.dept);
set('joinedEl',   user.joined);
set('idEl',       `#${user.id}`);

const roleEl = document.getElementById('roleEl');
roleEl.textContent = user.role;
roleEl.className   = `user-role ${roleClass(user.role)}`;

// Stats
set('docsEl',    Math.floor(Math.random() * 40 + 5));
set('ticketsEl', Math.floor(Math.random() * 8));
set('daysEl',    daysSince(user.joined));

// Warn if injected
if (wasInjected) {
  document.getElementById('warnBanner').style.display = '';
}

// Activity feed
const ACTIVITIES = [
  { text: 'Logged in from 192.168.1.42',           time: 'Just now',      color: '#2563EB' },
  { text: 'Viewed Q2 Financial Report',            time: '2 hours ago',   color: '#059669' },
  { text: 'Updated profile information',           time: 'Yesterday',     color: '#059669' },
  { text: 'Submitted support ticket #4821',        time: '3 days ago',    color: '#D97706' },
  { text: 'Accessed HR policy documents',          time: '1 week ago',    color: '#059669' },
  { text: 'Password changed successfully',         time: '2 weeks ago',   color: '#059669' },
];

const actList = document.getElementById('activityList');
ACTIVITIES.forEach(a => {
  const div = document.createElement('div');
  div.className = 'act-item';
  div.innerHTML = `
    <div class="act-dot" style="background:${a.color};"></div>
    <div>
      <div class="act-text">${a.text}</div>
      <div class="act-time">${a.time}</div>
    </div>`;
  actList.appendChild(div);
});

function logout() {
  sessionStorage.clear();
  window.location.href = '/';
}
