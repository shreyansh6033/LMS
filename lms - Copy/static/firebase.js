import { initializeApp } from "https://www.gstatic.com/firebasejs/10.12.2/firebase-app.js";
import { getAuth, signInWithEmailAndPassword } from "https://www.gstatic.com/firebasejs/10.12.2/firebase-auth.js";

const configEl = document.getElementById("firebase-config");
const form = document.getElementById("firebase-admin-form");
const emailInput = document.getElementById("admin-email");
const passwordInput = document.getElementById("admin-password");
const tokenInput = document.getElementById("id_token");

if (!configEl || !form || !emailInput || !passwordInput || !tokenInput) {
  console.warn("Firebase admin login elements not found.");
} else {
  const firebaseConfig = JSON.parse(configEl.textContent);
  const app = initializeApp(firebaseConfig);
  const auth = getAuth(app);

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const email = emailInput.value.trim();
    const password = passwordInput.value;
    if (!email || !password) {
      form.submit();
      return;
    }

    try {
      const credential = await signInWithEmailAndPassword(auth, email, password);
      tokenInput.value = await credential.user.getIdToken();
      form.submit();
    } catch (error) {
      alert("Firebase login failed. Check your admin account and try again.");
    }
  });
}
