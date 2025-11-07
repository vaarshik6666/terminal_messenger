// --------------------
// Hacker Terminal Messenger Client
// --------------------

const myIdSpan = document.getElementById('my-id');
const peerIdInput = document.getElementById('peer-id-input');
const connectBtn = document.getElementById('connect-btn');
const requestModal = document.getElementById('request-modal');
const requesterIdSpan = document.getElementById('requester-id');
const acceptBtn = document.getElementById('accept-btn');
const declineBtn = document.getElementById('decline-btn');
const connectScreen = document.getElementById('connect-screen');
const chatScreen = document.getElementById('chat-screen');
const messagesDiv = document.getElementById('messages');
const messageInput = document.getElementById('message-input');
const sendBtn = document.getElementById('send-btn');
const disconnectBtn = document.getElementById('disconnect-btn');

let ws;
let myId = null;
let peerId = null;
let myKeys = null; // { publicKey, privateKey }
let sharedSecret = null; // CryptoKey for AES-GCM encryption

// Connect on page load
function setupWebSocket() {
  ws = new WebSocket('ws://localhost:8080');

  ws.onmessage = async (event) => {
    let msg = {};
    try {
      msg = JSON.parse(event.data);
    } catch {
      return;
    }

    switch (msg.type) {
      case "assign_id":
        myId = msg.id;
        myIdSpan.textContent = myId;
        break;

      case "incoming_request":
        showRequestModal(msg.fromId);
        break;

      case "request_accepted":
        peerId = msg.peerId;
        await startKeyExchange();
        break;

      case "request_declined":
        alert("Your chat request was declined.");
        peerId = null;
        hideRequestModal();
        break;

      case "key_exchange":
        await handleKeyExchange(msg.data);
        break;

      case "encrypted_message":
        if (!sharedSecret) return;
        const plaintext = await decryptMessage(sharedSecret, msg.data);
        addMessage(`[Peer] ${plaintext}`);
        break;

      case "peer_disconnected":
        addMessage("[SYSTEM] Peer disconnected. Chat erased.");
        sendBtn.disabled = true;
        messageInput.disabled = true;
        break;
    }
  };

  ws.onclose = () => {
    location.reload();
  };
}
setupWebSocket();

// Show/hide modal for incoming requests
function showRequestModal(fromId) {
  requesterIdSpan.textContent = fromId;
  requestModal.classList.remove('hidden');
}

function hideRequestModal() {
  requestModal.classList.add('hidden');
}

// Add message lines in chat display
function addMessage(msg) {
  const div = document.createElement('div');
  div.textContent = msg;
  messagesDiv.appendChild(div);
  messagesDiv.scrollTop = messagesDiv.scrollHeight;
}

// Transition UI to chat screen
function enterChat() {
  connectScreen.classList.add('hidden');
  chatScreen.classList.remove('hidden');
  sendBtn.disabled = false;
  messageInput.disabled = false;
  messagesDiv.innerHTML = "";
}

// ----------------
// Button handlers
// ----------------

connectBtn.onclick = () => {
  const targetId = peerIdInput.value.trim();
  if (!/^\d{6}$/.test(targetId)) {
    alert("Please enter a valid 6-digit secret number.");
    return;
  }
  ws.send(JSON.stringify({ type: "request_chat", targetId }));
};

acceptBtn.onclick = async () => {
  const fromId = requesterIdSpan.textContent;
  hideRequestModal();
  ws.send(JSON.stringify({ type: "accept_chat", targetId: fromId }));

  // Generate keys immediately upon acceptance
  myKeys = await generateKeys();
  const pubKeyRaw = await exportPublicKey(myKeys.publicKey);

  ws.send(JSON.stringify({
    type: "key_exchange",
    targetId: fromId,
    data: pubKeyRaw
  }));

  peerId = fromId;
};

declineBtn.onclick = () => {
  const fromId = requesterIdSpan.textContent;
  ws.send(JSON.stringify({ type: "decline_chat", targetId: fromId }));
  hideRequestModal();
};

sendBtn.onclick = async () => {
  const plaintext = messageInput.value.trim();
  if (!plaintext) return;
  messageInput.value = '';
  addMessage(`[You] ${plaintext}`);
  const encrypted = await encryptMessage(sharedSecret, plaintext);
  ws.send(JSON.stringify({
    type: "encrypted_message",
    targetId: peerId,
    data: encrypted
  }));
};

disconnectBtn.onclick = () => {
  if (peerId) {
    ws.send(JSON.stringify({ type: "disconnect_chat", targetId: peerId }));
  }
  location.reload();
};

// --------------------
// Cryptography helpers
// --------------------

async function generateKeys() {
  return await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveKey"]
  );
}

async function exportPublicKey(publicKey) {
  // Export ECDH public key as raw ArrayBuffer, then to Base64 for transmission
  const raw = await crypto.subtle.exportKey("raw", publicKey);
  return arrayBufferToBase64(raw);
}

async function importPublicKey(rawB64) {
  const raw = base64ToArrayBuffer(rawB64);
  return await crypto.subtle.importKey(
    "raw",
    raw,
    { name: "ECDH", namedCurve: "P-256" },
    true,
    []
  );
}

async function deriveSharedSecret(privateKey, peerPublicKeyB64) {
  const pubKey = await importPublicKey(peerPublicKeyB64);
  return await crypto.subtle.deriveKey(
    { name: "ECDH", public: pubKey },
    privateKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

/**
 * Starts key exchange as the initiator after receiving acceptance.
 * Generates key pair and sends public key to peer.
 */
async function startKeyExchange() {
  myKeys = await generateKeys();
  const pubKeyRaw = await exportPublicKey(myKeys.publicKey);
  ws.send(JSON.stringify({
    type: "key_exchange",
    targetId: peerId,
    data: pubKeyRaw
  }));
}

/**
 * Handles receiving peer's public key for ECDH and derives the shared AES-GCM key.
 * Then transitions UI to chat screen.
 * @param {string} peerPublicKeyB64 
 */
async function handleKeyExchange(peerPublicKeyB64) {
  if (!myKeys) {
    // If this client didn't initiate, generate keys now
    myKeys = await generateKeys();
    const pubKeyRaw = await exportPublicKey(myKeys.publicKey);
    // Send our public key back to peer
    ws.send(JSON.stringify({
      type: "key_exchange",
      targetId: peerId,
      data: pubKeyRaw
    }));
  }
  sharedSecret = await deriveSharedSecret(myKeys.privateKey, peerPublicKeyB64);
  enterChat();
}

/**
 * Encrypt a plain text message using AES-GCM sharedSecret.
 * Returns an object with Base64 iv and ciphertext.
 * @param {CryptoKey} secretKey 
 * @param {string} plaintext 
 * @returns {Promise<{iv:string, ciphertext:string}>}
 */
async function encryptMessage(secretKey, plaintext) {
  const encoder = new TextEncoder();
  const iv = crypto.getRandomValues(new Uint8Array(12)); // recommended 12-byte IV
  const encryptedBuffer = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    secretKey,
    encoder.encode(plaintext)
  );
  return {
    iv: arrayBufferToBase64(iv.buffer),
    ciphertext: arrayBufferToBase64(encryptedBuffer),
  };
}

/**
 * Decrypt AES-GCM encrypted message.
 * @param {CryptoKey} secretKey 
 * @param {{iv:string, ciphertext:string}} encrypted 
 * @returns {Promise<string>}
 */
async function decryptMessage(secretKey, encrypted) {
  try {
    const iv = base64ToArrayBuffer(encrypted.iv);
    const ciphertext = base64ToArrayBuffer(encrypted.ciphertext);
    const decryptedBuffer = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: new Uint8Array(iv) },
      secretKey,
      ciphertext
    );
    const decoder = new TextDecoder();
    return decoder.decode(decryptedBuffer);
  } catch {
    return "[Decryption failed]";
  }
}

// --- Helpers for Base64 <-> ArrayBuffer conversion ---

function arrayBufferToBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  for (let byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

function base64ToArrayBuffer(base64) {
  const binary = atob(base64);
  const buffer = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    buffer[i] = binary.charCodeAt(i);
  }
  return buffer.buffer;
}
