// DOM Elements
const myIdInput = document.getElementById('my-id');
const copyBtn = document.getElementById('copy-btn');
const peerIdInput = document.getElementById('peer-id');
const connectBtn = document.getElementById('connect-btn');
const disconnectBtn = document.getElementById('disconnect-btn');
const chatInput = document.getElementById('chat-input');
const sendBtn = document.getElementById('send-btn');
const terminalOutput = document.getElementById('terminal-output');
const connectScreen = document.getElementById('connect-screen');
const chatScreen = document.getElementById('chat-screen');
const statusBadge = document.getElementById('status-badge');
const connectedPeerIdDisplay = document.getElementById('connected-peer-id');

let peer = null;
let currentConnection = null;
let sharedSecretKey = null;

// Security: Derive a consistent key based on Room Code to act as an extra layer
// In a true secure setup, we would exchange keys via Diffie-Hellman. 
// WebRTC already does DTLS, so this adds an AES-GCM layer for visual "programmer" aesthetic and double encryption.
async function generateEncryptionKey(room1, room2) {
    // Sort so both peers generate the same key material from the two room codes
    const combined = [room1, room2].sort().join('-');
    const enc = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey(
        "raw",
        enc.encode(combined),
        { name: "PBKDF2" },
        false,
        ["deriveBits", "deriveKey"]
    );
    sharedSecretKey = await crypto.subtle.deriveKey(
        {
            name: "PBKDF2",
            salt: enc.encode("NEXUS-SALT-2026"),
            iterations: 100000,
            hash: "SHA-256"
        },
        keyMaterial,
        { name: "AES-GCM", length: 256 },
        true,
        ["encrypt", "decrypt"]
    );
    appendTerminalMessage('SYS', 'Generated AES-256-GCM Shared Key based on Peer Handshake.', true);
}

// Convert buffer to hex string for display
function buf2hex(buffer) {
    return [...new Uint8Array(buffer)].map(x => x.toString(16).padStart(2, '0')).join('');
}

// Convert hex string to buffer
function hex2buf(hexString) {
    const result = [];
    while (hexString.length >= 2) {
        result.push(parseInt(hexString.substring(0, 2), 16));
        hexString = hexString.substring(2, hexString.length);
    }
    return new Uint8Array(result).buffer;
}

async function encryptMessage(text) {
    if (!sharedSecretKey) return text;
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const encoded = new TextEncoder().encode(text);
    const ciphertext = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: iv },
        sharedSecretKey,
        encoded
    );
    return {
        iv: buf2hex(iv),
        ciphertext: buf2hex(ciphertext)
    };
}

async function decryptMessage(encryptedPayload) {
    if (!sharedSecretKey) return encryptedPayload;
    try {
        const iv = hex2buf(encryptedPayload.iv);
        const ciphertext = hex2buf(encryptedPayload.ciphertext);
        const decrypted = await crypto.subtle.decrypt(
            { name: "AES-GCM", iv: iv },
            sharedSecretKey,
            ciphertext
        );
        return new TextDecoder().decode(decrypted);
    } catch (e) {
        console.error("Decryption failed", e);
        return "[ENCRYPTED DATA: UNABLE TO DECRYPT]";
    }
}

// Generate a random 6-character room code
function generateRoomCode() {
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
    let code = '';
    for (let i = 0; i < 6; i++) {
        code += chars.charAt(Math.floor(Math.random() * chars.length));
    }
    return code;
}

const ROOM_CODE = generateRoomCode();

// Utility for terminal messages
function appendTerminalMessage(role, message, isSystem = false) {
    const time = new Date().toLocaleTimeString('en-US', { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });

    const row = document.createElement('div');
    row.className = 'msg-row';

    if (isSystem) {
        row.innerHTML = `<span class="sys-message">[SYS] ${time} - ${message}</span>`;
    } else {
        const roleClass = role === 'YOU' ? 'msg-sender self' : 'msg-sender';
        const escapedMessage = message.replace(/</g, "&lt;").replace(/>/g, "&gt;");
        row.innerHTML = `<span class="msg-time">[${time}]</span><span class="${roleClass}">${role}</span>: <span class="msg-content">${escapedMessage}</span>`;
    }

    terminalOutput.appendChild(row);
    terminalOutput.scrollTop = terminalOutput.scrollHeight;
}

// Initialize PeerJS
function initPeer() {
    appendTerminalMessage('SYS', 'Initializing P2P Node...', true);

    // PeerJS provides WebRTC signaling.
    peer = new Peer('NEXUS-' + ROOM_CODE, {
        debug: 2
    });

    peer.on('open', (id) => {
        myIdInput.value = id.replace('NEXUS-', '');
        statusBadge.textContent = 'ONLINE';
        statusBadge.className = 'status-online';
        appendTerminalMessage('SYS', 'Node registered on P2P network.', true);
    });

    peer.on('connection', (conn) => {
        if (currentConnection) {
            conn.close();
            return;
        }
        setupConnection(conn);
    });

    peer.on('error', (err) => {
        console.error(err);
        appendTerminalMessage('SYS', `Error: ${err.type}`, true);
        if (err.type === 'peer-unavailable') {
            alert('Room code not found or peer is offline.');
        }
        statusBadge.textContent = 'ERROR';
        statusBadge.className = 'status-offline';
    });
}

// Setup a P2P Connection
function setupConnection(conn) {
    currentConnection = conn;

    const onOpen = async () => {
        const peerRoomCode = conn.peer.replace('NEXUS-', '');
        await generateEncryptionKey(ROOM_CODE, peerRoomCode);

        connectScreen.classList.remove('active');
        chatScreen.classList.add('active');

        connectedPeerIdDisplay.textContent = peerRoomCode;

        terminalOutput.innerHTML = '';
        appendTerminalMessage('SYS', `Secure tunnel established with ${peerRoomCode}`, true);
        appendTerminalMessage('SYS', `P2P WebRTC connection active. Transport Encrypted (DTLS) + Payload Encrypted (AES-GCM).`, true);
    };

    if (conn.open) {
        onOpen();
    } else {
        conn.on('open', onOpen);
    }

    conn.on('data', async (data) => {
        if (data.type === 'chat') {
            const decryptedMessage = await decryptMessage(data.payload);
            appendTerminalMessage('PEER', decryptedMessage);
        }
    });

    conn.on('close', () => {
        appendTerminalMessage('SYS', 'Connection closed by peer.', true);
        disconnect();
    });
}

// Actions
function connectToPeer() {
    const rawId = peerIdInput.value.trim().toUpperCase();
    if (!rawId) return;
    if (rawId === ROOM_CODE) {
        alert("Cannot connect to yourself.");
        return;
    }

    statusBadge.textContent = 'CONNECTING...';
    statusBadge.className = 'status-connecting';

    const targetId = 'NEXUS-' + rawId;
    const conn = peer.connect(targetId, {
        reliable: true
    });

    setupConnection(conn);
}

function disconnect() {
    if (currentConnection) {
        currentConnection.close();
        currentConnection = null;
    }

    chatScreen.classList.remove('active');
    connectScreen.classList.add('active');
    connectedPeerIdDisplay.textContent = 'unknown';

    statusBadge.textContent = 'ONLINE';
    statusBadge.className = 'status-online';
    peerIdInput.value = '';
}

async function sendMessage() {
    const text = chatInput.value.trim();
    if (!text || !currentConnection) return;

    const encryptedPayload = await encryptMessage(text);

    currentConnection.send({
        type: 'chat',
        payload: encryptedPayload
    });

    appendTerminalMessage('YOU', text);
    chatInput.value = '';
}

// Event Listeners
copyBtn.addEventListener('click', () => {
    const fullUrl = window.location.origin + window.location.pathname.replace('index.html', 'chat.html') + '?room=' + ROOM_CODE;
    // We use navigator.clipboard for a cleaner experience copying the full URL
    navigator.clipboard.writeText(fullUrl).then(() => {
        copyBtn.textContent = 'Copied URL!';
        setTimeout(() => copyBtn.textContent = 'Copy URL', 2000);
    }).catch(err => {
        // Fallback
        myIdInput.select();
        document.execCommand('copy');
        copyBtn.textContent = 'Copied Code!';
        setTimeout(() => copyBtn.textContent = 'Copy URL', 2000);
    });
});

connectBtn.addEventListener('click', connectToPeer);

peerIdInput.addEventListener('keypress', (e) => {
    if (e.key === 'Enter') connectToPeer();
});

sendBtn.addEventListener('click', sendMessage);

chatInput.addEventListener('keypress', (e) => {
    if (e.key === 'Enter') sendMessage();
});

disconnectBtn.addEventListener('click', disconnect);

// Handle URL Parameters for direct room joining
const urlParams = new URLSearchParams(window.location.search);
const roomParam = urlParams.get('room');
if (roomParam) {
    peerIdInput.value = roomParam;
    // Optional: auto-connect
    // connectToPeer(); 
}

// Start
initPeer();
