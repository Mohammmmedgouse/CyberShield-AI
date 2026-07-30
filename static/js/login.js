// ======================================
// Password Toggle
// ======================================

const toggle = document.getElementById("togglePassword");
const password = document.getElementById("password");

if (toggle && password) {
    toggle.addEventListener("click", () => {
        if (password.type === "password") {
            password.type = "text";
            toggle.innerHTML = '<i class="fa-solid fa-eye-slash"></i>';
        } else {
            password.type = "password";
            toggle.innerHTML = '<i class="fa-solid fa-eye"></i>';
        }
    });
}

// ======================================
// Login Button Loading Animation
// ======================================

const form = document.querySelector("form");
const btn = document.querySelector(".login-btn");

if (form && btn) {
    form.addEventListener("submit", () => {

        btn.disabled = true;

        btn.innerHTML = `
            <i class="fa-solid fa-spinner fa-spin"></i>
            Authenticating...
        `;

    });
}