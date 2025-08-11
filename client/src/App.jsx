// client/src/App.jsx
import React, { useState, useEffect, useRef } from "react";
import io from "socket.io-client";
import {
  generateKeyPair,
  exportPublicKeysToPem,
  importPublicKeyPem,
  generateAesKey,
  encryptAesGcm,
  wrapAesKey,
  ab2b64,
  b642ab,
  signData,
  unwrapAesKey,
  decryptAesGcm,
} from "./crypto-utils";

const SERVER = "http://localhost:3000";

function App() {
  const [username, setUsername] = useState("");
  const [loggedIn, setLoggedIn] = useState(false);
  const [socket, setSocket] = useState(null);
  const [userList, setUserList] = useState([]);
  const [keys, setKeys] = useState(null);
  const [messages, setMessages] = useState([]);
  const toRef = useRef();

  useEffect(() => {
    const t = setInterval(async () => {
      try {
        const r = await fetch(`${SERVER}/users`);
        const j = await r.json();
        setUserList(j.users || []);
      } catch (e) {}
    }, 2000);
    return () => clearInterval(t);
  }, []);

  async function handleGenAndRegister() {
    if (!username) return alert("enter username");
    const kp = await generateKeyPair();
    const { wrapPublicPem, signPublicPem } = await exportPublicKeysToPem(kp.wrapKeyPair.publicKey, kp.signKeyPair.publicKey);

    const payload = {
      username,
      publicKeyPem: JSON.stringify({ wrap: wrapPublicPem, sign: signPublicPem }),
    };
    await fetch(`${SERVER}/register`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });

    setKeys({ ...kp, wrapPublicPem, signPublicPem });
    const s = io(SERVER);
    s.on("connect", () => {
      s.emit("bind", username);
    });
    s.on("incoming_message", async (msg) => {
      const { from, encryptedKey, ciphertext, iv } = msg;
      try {
        const wrappedAb = b642ab(encryptedKey);
        const aesKey = await unwrapAesKey(wrappedAb, keys.wrapKeyPair.privateKey);

        const ptBuf = await decryptAesGcm(aesKey, b642ab(iv), b642ab(ciphertext));
        const plaintext = new TextDecoder().decode(ptBuf);

        setMessages(prev => [...prev, { from, plaintext }]);
      } catch (e) {
        console.error("decrypt error", e);
        setMessages(prev => [...prev, { from, plaintext: "[decryption failed]" }]);
      }
    });

    s.on("ids_alert", (a) => {
      alert(`IDS ALERT: ${JSON.stringify(a)}`);
    });
    s.on("blacklisted", (b) => {
      alert(`BLACKLISTED: ${JSON.stringify(b)}`);
    });
    s.on("delivery_error", (d) => {
      console.warn("delivery_error", d);
    });

    setSocket(s);
    setLoggedIn(true);
    alert("registered and connected");
  }

  async function handleSend() {
    const to = toRef.current.value;
    const text = document.getElementById("msgtext").value;
    if (!to || !text) return alert("target and text required");
    if (!keys) return alert("keys not ready");

    const r = await fetch(`${SERVER}/get_public?username=${encodeURIComponent(to)}`);
    if (r.status !== 200) return alert("recipient public key not found");
    const j = await r.json();
    const pubObj = JSON.parse(j.publicKeyPem);
    const recipientWrapPem = pubObj.wrap;

    const recipientWrapKey = await importPublicKeyPem(recipientWrapPem, "RSA-OAEP");

    const aesKey = await generateAesKey();
    const { ciphertext, iv } = await encryptAesGcm(aesKey, text);

    const wrappedKey = await wrapAesKey(aesKey, recipientWrapKey);

    const signature = await signData(keys.signKeyPair.privateKey, [ciphertext, wrappedKey, iv]);

    const payload = {
      from: username,
      to,
      encryptedKey: ab2b64(wrappedKey),
      ciphertext: ab2b64(ciphertext),
      iv: ab2b64(iv),
      signature: ab2b64(signature),
    };

    socket.emit("send_message", payload);
    console.log("sent", payload);
  }

  function simulateBadSignature() {
    alert("To simulate bad signature, edit the code to tamper the payload.signature or create an explicit tamper function.");
  }

  return (
    <div style={{ padding: 20 }}>
      <h2>Secure Messaging Demo</h2>
      {!loggedIn ? (
        <div>
          <input placeholder="username" value={username} onChange={(e) => setUsername(e.target.value)} />
          <button onClick={handleGenAndRegister}>Generate keys & Register</button>
          <div>
            <h4>Known users (auto-refresh)</h4>
            <ul>{userList.map(u => <li key={u}>{u}</li>)}</ul>
          </div>
        </div>
      ) : (
        <div>
          <div>
            <label>To: </label>
            <input ref={toRef} placeholder="recipient username" />
          </div>
          <div>
            <textarea id="msgtext" placeholder="Type message..." rows={4} cols={60} />
          </div>
          <button onClick={handleSend}>Send (encrypted + signed)</button>
          <button onClick={simulateBadSignature} style={{ marginLeft: 10 }}>Simulate bad signature</button>

          <h4>Messages</h4>
          <ul>
            {messages.map((m, i) => <li key={i}><b>{m.from}:</b> {m.plaintext}</li>)}
          </ul>
        </div>
      )}
    </div>
  );
}

export default App;
