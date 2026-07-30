document.addEventListener("DOMContentLoaded", () => {

    animateCards();

});

/* ===========================================================
   System Detail Modal
   Called from an inline onclick in dashboard.html with the
   full system object (already rendered server-side as JSON),
   so no extra request is needed to show the details.
=========================================================== */

function openSystemModal(system){

    document.getElementById("modalSystemName").innerText = system.name;

    const badge = document.getElementById("modalStatusBadge");
    badge.innerText = system.status;
    badge.className = "status " + (system.status === "Threat" ? "danger" : (system.status === "Needs Review" ? "review" : "waiting"));

    document.getElementById("modalAttack").innerText = system.attack;
    document.getElementById("modalConfidence").innerText = system.confidence + "%";
    document.getElementById("modalExplanation").innerText = system.info.explanation;
    document.getElementById("modalReason").innerText = system.info.reason;

    const list = document.getElementById("modalPrecautions");
    list.innerHTML = "";

    system.info.precautions.forEach(p => {
        const li = document.createElement("li");
        li.innerText = p;
        list.appendChild(li);
    });

    document.getElementById("systemModal").classList.add("open");
    document.body.style.overflow = "hidden";

}

function closeSystemModal(){

    document.getElementById("systemModal").classList.remove("open");
    document.body.style.overflow = "";

}

document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closeSystemModal();
});

function animateCards(){

    const numbers = document.querySelectorAll(".card h2");

    numbers.forEach(card => {

        let target = parseFloat(card.innerText);

        if (isNaN(target) || target === 0) return;

        let count = 0;

        let increment = target / 60;

        const timer = setInterval(()=>{

            count += increment;

            if(count >= target){

                card.innerText = target % 1 === 0 ? target : target.toFixed(2);
                clearInterval(timer);

            }
            else{

                card.innerText = target % 1 === 0
                    ? Math.floor(count)
                    : count.toFixed(2);

            }

        },20);

    });

}

const attackCtx = document.getElementById("attackChart");

if (attackCtx) {

    new Chart(attackCtx, {

        type: "doughnut",

        data: {

            labels: ["Attack", "Safe"],

            datasets: [{

                data: [
                    dashboardData.attack,
                    dashboardData.safe
                ],

                backgroundColor: [
                    "#ef4444",
                    "#10b981"
                ],

                borderWidth: 0

            }]

        },

        options: {

            responsive: true,
            maintainAspectRatio: false,

            plugins: {

                legend: {
                    labels: {
                        color: "#ffffff"
                    }
                }

            }

        }

    });

}

const summaryCtx = document.getElementById("summaryChart");

if (summaryCtx) {

    new Chart(summaryCtx, {

        type: "bar",

        data: {

            labels: [
                "Total",
                "Attack",
                "Safe"
            ],

            datasets: [{

                label: "Records",

                data: [
                    dashboardData.total,
                    dashboardData.attack,
                    dashboardData.safe
                ],

                backgroundColor: [
                    "#3b82f6",
                    "#ef4444",
                    "#10b981"
                ],

                borderRadius: 8

            }]

        },

        options: {

            responsive: true,
            maintainAspectRatio: false,

            plugins: {

                legend: {
                    labels: {
                        color: "#ffffff"
                    }
                }

            },

            scales: {

                x: {

                    ticks: {
                        color: "#ffffff"
                    },

                    grid: {
                        display: false
                    }

                },

                y: {

                    beginAtZero: true,

                    ticks: {
                        color: "#ffffff"
                    },

                    grid: {
                        color: "rgba(255,255,255,0.08)"
                    }

                }

            }

        }

    });

}

const cards = document.querySelectorAll(".card");

cards.forEach((card,index)=>{

    card.style.opacity=0;

    card.style.transform="translateY(20px)";

    setTimeout(()=>{

        card.style.transition=".5s";

        card.style.opacity=1;

        card.style.transform="translateY(0)";

    },index*150);

});