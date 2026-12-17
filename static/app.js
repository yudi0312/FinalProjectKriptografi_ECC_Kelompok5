"use strict";

const byId = (id) => document.getElementById(id);
const token = document.querySelector('meta[name="csrf-token"]').content;
const SVG_NS = "http://www.w3.org/2000/svg";
const states = {
  NOT_STARTED: "Belum dimulai",
  VOTING_OPEN: "Voting dibuka",
  READY_FOR_TALLY: "Siap dihitung",
  COMPLETED: "Selesai",
};
const pctSteps = [0, 10, 20, 25, 30, 33, 40, 50, 60, 67, 70, 75, 80, 90, 100];
let election = null;
let busy = false;

function element(tag, value, className) {
  const node = document.createElement(tag);
  if (value !== undefined) node.textContent = value;
  if (className) node.className = className;
  return node;
}

function snapPercent(percent) {
  let closest = 0;
  let minDiff = Infinity;
  for (const step of pctSteps) {
    const diff = Math.abs(step - percent);
    if (diff < minDiff) {
      minDiff = diff;
      closest = step;
    }
  }
  return String(closest);
}

function createCheckIcon() {
  const wrap = element("span", undefined, "voter-check");
  wrap.setAttribute("aria-hidden", "true");
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 16 16");
  svg.setAttribute("width", "14");
  svg.setAttribute("height", "14");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "2.2");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  const path = document.createElementNS(SVG_NS, "path");
  path.setAttribute("d", "M3.5 8.5L6.5 11.5L12.5 4.5");
  svg.append(path);
  wrap.append(svg);
  return wrap;
}

function notice(message, error = false) {
  const node = byId("notice");
  node.textContent = message;
  node.dataset.error = String(error);
}

function setControls() {
  const status = election?.state;
  const startBtn = byId("start");
  const canRestartManual = status === "COMPLETED";
  startBtn.disabled = busy || !["NOT_STARTED", "COMPLETED"].includes(status);
  startBtn.textContent = canRestartManual ? "Mulai Pemilihan Manual" : "Mulai Pemilihan";
  byId("demo").disabled = busy || !status;
  byId("reset").disabled = busy || !election?.election_id;
  byId("vote-fields").disabled = busy || status !== "VOTING_OPEN";
  byId("tally").disabled = busy || status !== "READY_FOR_TALLY";
  byId("tally").hidden = status === "COMPLETED";
  byId("continue").hidden = status !== "VOTING_OPEN";
  byId("view-result").hidden = !["READY_FOR_TALLY", "COMPLETED"].includes(status);
  document.querySelectorAll("[data-scenario]").forEach((button) => { button.disabled = busy; });
}

function detail(label, value) {
  const wrapper = element("details");
  const short = value.length > 24 ? value.slice(0, 16) + "…" : value;
  wrapper.append(element("summary", label + " · " + short));
  const block = element("div", undefined, "hex-block");
  block.append(element("code", value));
  const copy = element("button", "Salin", "copy-btn");
  copy.type = "button";
  if (!navigator.clipboard) copy.hidden = true;
  copy.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(value);
      copy.textContent = "Tersalin";
    } catch {
      copy.textContent = "Salin manual";
    }
  });
  block.append(copy);
  wrapper.append(block);
  return wrapper;
}

function point(label, value) {
  if (!value) return element("p", label + " belum tersedia.", "empty-state");
  if (value.identity) return detail(label, "O");
  const wrapper = element("details");
  wrapper.append(element("summary", label + " · x " + value.x.slice(0, 12) + "…"));
  wrapper.append(detail("x", value.x), detail("y", value.y));
  return wrapper;
}

function renderResult(result) {
  const output = byId("tally-output");
  output.replaceChildren();
  if (!result) return;
  const steps = element("ol", undefined, "tally-steps");
  for (const step of [
    "Kumpulkan ciphertext sah",
    "Agregasi C1 menjadi R",
    "Agregasi C2 menjadi S",
    "Dekripsi agregat T = S − dR",
    "Cocokkan hasil dengan kelipatan G",
  ]) {
    steps.append(element("li", step));
  }
  output.append(steps, point("R", result.r), point("S", result.s), point("T = S - dR", result.decrypted));
  output.append(
    element("p", "S - dR = " + result.a + "G" + (result.a === 0 ? " (O)" : ""), "formula-highlight"),
  );
  const candidates = element("div", undefined, "grid");
  for (const [name, count, percent] of [["A", result.a, result.percent_a], ["B", result.b, result.percent_b]]) {
    const isWinner = result.winner === name;
    const card = element("div", undefined, isWinner ? "result-card result-card-winner" : "result-card");
    const head = element("div", undefined, "result-card-head");
    const titleGroup = element("div", undefined, "actions");
    titleGroup.append(element("strong", "Kandidat " + name));
    if (isWinner) titleGroup.append(element("span", "Unggul", "winner-badge"));
    const scoreText = count + " suara (" + percent.toLocaleString("id-ID") + "%)";
    head.append(titleGroup, element("span", scoreText, "result-score"));

    const track = element("div", undefined, "result-bar-track");
    track.setAttribute("role", "progressbar");
    track.setAttribute("aria-valuemin", "0");
    track.setAttribute("aria-valuemax", "100");
    track.setAttribute("aria-valuenow", String(Math.round(percent)));
    track.setAttribute("aria-label", "Kandidat " + name + " " + scoreText);
    const fill = element("div", undefined, name === "B" ? "result-bar-fill result-bar-fill-b" : "result-bar-fill");
    fill.dataset.pct = snapPercent(percent);
    track.append(fill);

    card.append(head, track);
    candidates.append(card);
  }
  output.append(
    candidates,
    element(
      "p",
      "Total ballot sah: " + result.total + " · " + (result.winner ? "Pemenang: Kandidat " + result.winner : "Hasil seri"),
      "tally-summary",
    ),
  );
}

function render(data) {
  const oldId = election?.election_id;
  election = data;
  for (const field of ["registered", "accepted", "rejected"]) byId(field).textContent = data[field];
  const statusEl = byId("status");
  statusEl.textContent = states[data.state];
  statusEl.dataset.state = data.state;

  byId("election-id").textContent = data.election_id ?? "Belum tersedia";
  const pct = data.registered > 0 ? Math.round((data.accepted / data.registered) * 100) : 0;
  const progressBar = byId("progress");
  progressBar.setAttribute("aria-valuemax", String(data.registered));
  progressBar.setAttribute("aria-valuenow", String(data.accepted));
  byId("progress-fill").dataset.pct = snapPercent(pct);
  byId("progress-label").textContent = data.accepted + " dari " + data.registered + " pemilih";
  byId("progress-percent").textContent = pct + "%";

  const list = byId("voter-status");
  list.replaceChildren(
    ...data.voters.map((voter) => {
      const li = element("li");
      li.dataset.voted = String(voter.voted);
      const indicator = voter.voted ? createCheckIcon() : element("span", undefined, "voter-dot");
      if (!voter.voted) indicator.setAttribute("aria-hidden", "true");
      li.append(indicator, document.createTextNode(voter.id + " · " + (voter.voted ? "Sudah memilih" : "Belum memilih")));
      return li;
    }),
  );

  const select = byId("voter-select");
  const previousVoter = oldId === data.election_id ? select.value : "";
  select.replaceChildren(
    new Option("Pilih ID pemilih", ""),
    ...data.voters.filter((voter) => !voter.voted).map((voter) => new Option(voter.id, voter.id)),
  );
  select.value = Array.from(select.options).some((option) => option.value === previousVoter) ? previousVoter : "";
  if (oldId !== data.election_id) {
    byId("vote-form").reset();
    byId("vote-feedback").textContent = data.state === "VOTING_OPEN" ? "Pilih pemilih dan kandidat." : "Sesi demo selesai.";
  }
  if (data.state === "NOT_STARTED") byId("vote-feedback").textContent = "Mulai sesi untuk memilih.";

  byId("public-points").replaceChildren(point("Generator G", data.generator), point("Kunci publik Q", data.authority_key));
  const latest = data.latest;
  const ballots = data.ballots ?? [];
  if (ballots.length) {
    byId("ciphertext").replaceChildren(
      ...ballots.map((b) => {
        const item = element("details");
        const c1Preview = b.c1.identity ? "O" : b.c1.x.slice(0, 10) + "…";
        const c2Preview = b.c2.identity ? "O" : b.c2.x.slice(0, 10) + "…";
        item.append(
          element("summary", `${b.voter_id} · C1 ${c1Preview} · C2 ${c2Preview}`),
          point("C1", b.c1),
          point("C2", b.c2),
        );
        return item;
      }),
    );
  } else {
    byId("ciphertext").replaceChildren(element("p", "Ciphertext C1 dan C2 akan tampil setelah ballot pertama diterima.", "empty-state"));
  }
  byId("verification").replaceChildren(
    ...(latest
      ? [
          element("p", "Ballot " + latest.voter_id + " · " + (latest.verified ? "Signature valid" : "Signature ditolak"), "passed"),
          detail("Digest SHA-256", latest.digest),
          detail("Signature", latest.signature),
          point("Kunci verifikasi", latest.verification_key),
        ]
      : [element("p", "Bukti akan tampil setelah ballot diterima.", "empty-state")]),
  );
  renderResult(data.result);
  setControls();
}

async function request(path, payload) {
  const config = payload === undefined ? {} : {
    method: "POST",
    headers: {"Content-Type": "application/json", "X-CSRF-Token": token},
    body: JSON.stringify(payload),
  };
  const response = await fetch("/api/" + path, config);
  const data = await response.json();
  if (!response.ok) throw new Error(data.error?.message ?? "Permintaan gagal.");
  return data;
}

async function action(operation, pending, onError) {
  if (busy) return;
  busy = true;
  setControls();
  notice(pending);
  try {
    await operation();
  } catch (error) {
    if (onError) onError(error);
    try {
      render(await request("election"));
    } catch {
      // Preserve the last known snapshot when the server is unavailable.
    }
    notice(error.message, true);
  } finally {
    busy = false;
    setControls();
  }
}

function confirmAction(title, message) {
  const dialog = byId("confirm-dialog");
  byId("confirm-title").textContent = title;
  byId("confirm-message").textContent = message;
  dialog.returnValue = "cancel";
  dialog.showModal();
  return new Promise((resolve) => {
    dialog.addEventListener("close", () => resolve(dialog.returnValue === "confirm"), {once: true});
  });
}

function mutate(route, payload, message, section) {
  return action(async () => {
    render(await request("election/" + route, payload));
    notice(message);
    if (section) location.hash = section;
  }, "Memproses permintaan…");
}

byId("start").addEventListener("click", async () => {
  if (election?.state === "COMPLETED") {
    const payload = {election_id: election.election_id, revision: election.revision, confirm: true};
    if (await confirmAction("Mulai pemilihan manual baru?", "Hasil sesi sebelumnya akan diganti dengan sesi voting manual baru.")) {
      mutate("reset", payload, "Pemilihan manual baru dibuka.", "voting");
    }
    return;
  }
  mutate("start", {}, "Pemilihan dibuka.", "voting");
});
byId("tally").addEventListener("click", () => mutate("tally", {election_id: election.election_id}, "Tally selesai.", "results"));
byId("reset").addEventListener("click", async () => {
  const payload = {election_id: election.election_id, revision: election.revision, confirm: true};
  if (await confirmAction("Reset pemilihan?", "Ballot lama akan dihapus dan sesi baru akan dibuka.")) {
    mutate("reset", payload, "Sesi baru siap.", "dashboard");
  }
});
byId("demo").addEventListener("click", async () => {
  const payload = {election_id: election.election_id, revision: election.revision};
  if (payload.election_id) {
    if (!await confirmAction("Ganti sesi dengan demo?", "Demo akan mengganti sesi pemilihan yang sedang aktif.")) return;
    payload.confirm = true;
  }
  mutate("demo", payload, "Demo selesai. Hasil berasal dari lima ballot sah.", "results");
});
byId("vote-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const fields = new FormData(event.currentTarget);
  const payload = {election_id: election.election_id, voter_id: fields.get("voter"), candidate: fields.get("candidate")};
  if (!await confirmAction("Kirim surat suara?", "Pilihan ini akan dikirim untuk " + payload.voter_id + ".")) return;
  await action(async () => {
    render(await request("election/votes", payload));
    byId("vote-form").reset();
    byId("vote-feedback").textContent = "Pilihan dikonfirmasi → EC ElGamal → SHA-256 → ECDSA → signature terverifikasi → ballot diterima.";
    notice("Ballot diterima.");
  }, "Mengirim ballot ke backend…", (error) => {
    byId("vote-feedback").textContent = "Ballot ditolak. " + error.message;
  });
});

const labButtons = Array.from(document.querySelectorAll("[data-scenario]"));
labButtons.forEach((button) => {
  button.addEventListener("click", () => {
    labButtons.forEach((btn) => btn.setAttribute("aria-pressed", String(btn === button)));
    const output = byId("lab-output");
    output.dataset.status = "idle";
    output.textContent = "Memeriksa fixture sintetis…";
    action(async () => {
      const report = await request("lab", {scenario: button.dataset.scenario});
      const verify = {VALID: "Valid", INVALID: "Tidak valid", NOT_REACHED: "Belum diperiksa"};
      output.dataset.status = report.passed ? "pass" : "fail";
      output.replaceChildren(
        element("strong", (report.passed ? "PASS" : "FAIL") + " · " + button.textContent, report.passed ? "passed" : "failed"),
        element("p", "Target: " + report.expected + " · Aktual: " + report.actual),
        element("p", report.reason + " · ECDSA: " + verify[report.verification]),
        element("p", "Ballot sah dalam sesi lab: " + report.before + " → " + report.after),
      );
      notice("Pemeriksaan Security Lab selesai.");
    }, "Menjalankan Security Lab…", (error) => {
      output.dataset.status = "fail";
      output.textContent = error.message;
    });
  });
});

action(async () => {
  render(await request("election"));
  notice("Status pemilihan siap.");
}, "Memuat status pemilihan…");
