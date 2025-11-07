const WebSocket = require('ws');

const wss = new WebSocket.Server({ port: 8080 });
// Map secretNumber -> client WebSocket connection
const clients = new Map();

/**
 * Generate a unique 6-digit secret number that is not used by any connected client.
 */
function generateSecretNumber() {
  let num;
  do {
    num = Math.floor(100000 + Math.random() * 900000).toString();
  } while (clients.has(num));
  return num;
}

/**
 * Find the peer WebSocket client of a given client by scanning all connections.
 * Peers are linked by ws.peerId property.
 * @param {string} clientSecret - secretNumber of client
 * @returns {string|null} - secretNumber of the peer if found, else null
 */
function findPeer(clientSecret) {
  for (const [secret, ws] of clients.entries()) {
    if (ws.peerId === clientSecret) {
      return secret;
    }
  }
  return null;
}

wss.on('connection', (ws) => {
  // Assign a unique secret number to this client
  const secretNumber = generateSecretNumber();
  ws.secretNumber = secretNumber;
  ws.peerId = null;
  clients.set(secretNumber, ws);

  // Notify client of their secret number
  ws.send(JSON.stringify({ type: "assign_id", id: secretNumber }));

  ws.on('message', (msgRaw) => {
    let msg;
    // Parse JSON safely
    try {
      msg = JSON.parse(msgRaw);
    } catch {
      // Ignore malformed messages
      return;
    }

    const { type, targetId, data } = msg;

    switch (type) {
      case "request_chat": {
        // Forward incoming chat request to the target client
        const target = clients.get(targetId);
        if (target) {
          target.send(JSON.stringify({
            type: "incoming_request",
            fromId: ws.secretNumber
          }));
          // Register peerId for this client as the target
          ws.peerId = targetId;
        }
        break;
      }
      case "accept_chat": {
        // Inform original requester that chat was accepted
        const requester = clients.get(targetId);
        ws.peerId = targetId;
        if (requester) {
          requester.send(JSON.stringify({
            type: "request_accepted",
            peerId: ws.secretNumber
          }));
        }
        break;
      }
      case "decline_chat": {
        // Inform original requester that chat was declined
        const requester = clients.get(targetId);
        ws.peerId = null;
        if (requester) {
          requester.send(JSON.stringify({
            type: "request_declined",
            peerId: ws.secretNumber
          }));
        }
        break;
      }
      case "key_exchange":
      case "encrypted_message": {
        // Forward all key exchange and encrypted messages without inspecting the data
        const peer = clients.get(targetId);
        if (peer) {
          // Forward message preserving fromId for sender reference
          peer.send(JSON.stringify({
            type,
            fromId: ws.secretNumber,
            data
          }));
        }
        break;
      }
      case "disconnect_chat": {
        // Notify peer client that this client disconnected
        const peer = clients.get(targetId);
        if (peer) {
          peer.send(JSON.stringify({
            type: "peer_disconnected",
            fromId: ws.secretNumber
          }));
        }
        break;
      }
    }
  });

  ws.on('close', () => {
    // On client disconnect, notify peer if any
    if (ws.peerId) {
      const peer = clients.get(ws.peerId);
      if (peer) {
        peer.send(JSON.stringify({
          type: "peer_disconnected",
          fromId: ws.secretNumber
        }));
        peer.peerId = null;
      }
    }
    clients.delete(ws.secretNumber);
  });
});

console.log("WebSocket server running at ws://localhost:8080");
