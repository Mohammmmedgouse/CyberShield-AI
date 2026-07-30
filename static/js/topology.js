document.addEventListener("DOMContentLoaded", () => {

    const svg = document.getElementById("topologySvg");
    if (!svg) return;

    const NS = "http://www.w3.org/2000/svg";
    const cx = 450, cy = 300;
    const radius = 220;

    const systems = topologySystems || [];
    const total = systems.length;

    function el(tag, attrs) {
        const e = document.createElementNS(NS, tag);
        for (const k in attrs) e.setAttribute(k, attrs[k]);
        return e;
    }

    // connecting lines first (so nodes render on top)
    const linesGroup = el("g", { class: "topo-lines" });
    const nodesGroup = el("g", { class: "topo-nodes" });

    systems.forEach((s, i) => {
        const angle = (2 * Math.PI * i) / total - Math.PI / 2;
        const nx = cx + radius * Math.cos(angle);
        const ny = cy + radius * Math.sin(angle);

        const isThreat = s.status === "Threat";
        const isReview = s.status === "Needs Review";
        const statusClass = isThreat ? "threat" : (isReview ? "review" : "safe");

        // line from center server to this node
        const line = el("line", {
            x1: cx, y1: cy, x2: nx, y2: ny,
            class: "topo-link topo-link-" + statusClass
        });
        linesGroup.appendChild(line);

        // node group
        const g = el("g", { class: "topo-node", style: "cursor:pointer" });
        g.addEventListener("click", () => openSystemModal(s));

        if (isThreat) {
            const pulse = el("circle", { cx: nx, cy: ny, r: 14, class: "topo-pulse" });
            g.appendChild(pulse);
        }

        const dot = el("circle", {
            cx: nx, cy: ny, r: 10,
            class: "topo-dot topo-dot-" + statusClass
        });
        g.appendChild(dot);

        const label = el("text", {
            x: nx, y: ny + 26, class: "topo-label", "text-anchor": "middle"
        });
        label.textContent = s.name;
        g.appendChild(label);

        const sub = el("text", {
            x: nx, y: ny + 40, class: "topo-sublabel", "text-anchor": "middle"
        });
        sub.textContent = isThreat ? s.attack : s.status;
        g.appendChild(sub);

        nodesGroup.appendChild(g);
    });

    svg.appendChild(linesGroup);
    svg.appendChild(nodesGroup);

    // central server node, drawn last so it's on top
    const serverGlow = el("circle", { cx, cy, r: 44, class: "topo-server-glow" });
    const server = el("circle", { cx, cy, r: 32, class: "topo-server" });
    const serverLabel = el("text", { x: cx, y: cy + 58, class: "topo-server-label", "text-anchor": "middle" });
    serverLabel.textContent = "SOC CORE";

    svg.appendChild(serverGlow);
    svg.appendChild(server);
    svg.appendChild(serverLabel);

});
