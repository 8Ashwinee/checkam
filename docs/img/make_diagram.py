"""Generates how-it-works.svg (animated). Run: python docs/img/make_diagram.py"""
from pathlib import Path
from xml.sax.saxutils import escape as esc

W, H = 1200, 770
out = []
add = out.append


def box(x, y, w, h, title, subs=(), cls="n", tsize=14, center=True):
    add(f'<rect class="{cls}" x="{x}" y="{y}" width="{w}" height="{h}" rx="10"/>')
    cx = x + w / 2
    n = len(subs)
    top = y + (h - (18 + 15 * n)) / 2 + 14
    add(f'<text class="b" x="{cx}" y="{top:.0f}" text-anchor="middle" style="font-size:{tsize}px">{esc(title)}</text>')
    for i, s in enumerate(subs):
        add(f'<text class="s" x="{cx}" y="{top + 17 + 15 * i:.0f}" text-anchor="middle">{esc(s)}</text>')


def line(d, cls="l", arrow=True):
    add(f'<path class="{cls}" d="{d}"' + (' marker-end="url(#a)"' if arrow else "") + "/>")


def pill(cx, cy, w, text):
    add(f'<rect x="{cx - w / 2}" y="{cy - 10}" width="{w}" height="20" rx="10" fill="#0e141e"/>')
    add(f'<text class="s" x="{cx}" y="{cy + 4}" text-anchor="middle" style="font-size:11px">{esc(text)}</text>')


add(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" role="img" aria-labelledby="t d">')
add('<title id="t">How CheckAm checks a message</title>')
add('<desc id="d">A message arrives from the web app or the Telegram bot. Intake reads it, with a guard against instructions aimed at the AI. The Planner chooses checks, the Investigator runs ten checks in parallel against evidence tables, a campaign graph and analyst memory. The Critic re-counts every claim and can send work back to the Planner and the Investigator, up to three rounds. The Reporter writes and signs the answer. The case is stored without the person\'s number and feeds the scam radar, campaigns, the analyst desk, signed public alerts, notifications and a feedback review queue.</desc>')
add('<style>text{font-family:Segoe UI,Helvetica,Arial,sans-serif;fill:#d9dfe8}.n{fill:#141c29;stroke:#2f3d55;stroke-width:1.5}.h{stroke:#f5a524;stroke-width:2}.dt{fill:#12202f;stroke:#3b6ea8;stroke-width:1.5}.in{fill:#162219;stroke:#3f7a55;stroke-width:1.5}.c{fill:#1a2332;stroke:#2f3d55;stroke-width:1}.s{font-size:11px;fill:#8693a6}.b{font-size:14px;font-weight:600}.t{font-size:12px}.l{stroke:#5b6b85;stroke-width:1.5;fill:none}.d{stroke:#f5a524;stroke-width:1.5;fill:none;stroke-dasharray:5 4}@media (prefers-reduced-motion:reduce){.m{display:none}}</style>')
add(f'<rect width="{W}" height="{H}" rx="14" fill="#0e141e"/>')
add('<defs><marker id="a" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto"><path d="M0,0 L8,4 L0,8 z" fill="#5b6b85"/></marker></defs>')

# entry points
box(24, 92, 160, 46, "Web app", ("paste, photo, voice, share",), tsize=13)
box(24, 162, 160, 46, "Telegram bot", ("text, photo, buttons",), tsize=13)
line("M184,115 L224,143")
line("M184,185 L224,157")

# pipeline
Y, Hh = 120, 60
box(226, Y, 120, Hh, "Intake", ("reads text and photos",))
box(386, Y, 110, Hh, "Planner", ("picks the checks",))
box(536, Y, 130, Hh, "Investigator", ("checks in parallel",))
box(706, Y, 110, Hh, "Critic", ("re-counts every claim",), cls="n h")
box(856, Y, 110, Hh, "Reporter", ("writes and signs",))
box(1006, Y, 170, Hh, "Answer", ("verdict, evidence, steps",))
for a, b in ((346, 386), (496, 536), (666, 706), (816, 856), (966, 1006)):
    line(f"M{a},150 L{b - 1},150")

# the Critic can send work back
line("M761,120 L761,88 L441,88 L441,118", "d")
add('<text class="s" x="601" y="80" text-anchor="middle">objections: plan again (up to 3 rounds)</text>')
line("M791,180 L791,206 L640,206 L640,182", "d")
add('<text class="s" x="715" y="222" text-anchor="middle">not enough proof: look again</text>')

# guard under Intake
box(196, 214, 180, 44, "Guard", ("ignores orders aimed at the AI",), cls="c", tsize=12)
line("M286,180 L286,212")

# the ten checks
line("M560,180 L560,248")
add('<text class="s" x="486" y="266">The Investigator runs these ten checks together</text>')
checks = ["Number history", "Link history", "Site age (public registry)", "Who it claims to be", "Similar scam reports",
          "Genuine operator twin", "Sender name", "Analyst-style model reading", "Campaign membership", "What analysts confirmed"]
for i, c in enumerate(checks):
    cx = 486 + (i % 2) * 150
    cy = 276 + (i // 2) * 30
    add(f'<rect class="c" x="{cx}" y="{cy}" width="142" height="24" rx="6"/>')
    add(f'<text class="s" x="{cx + 71}" y="{cy + 16}" text-anchor="middle" style="font-size:10.5px;fill:#c3cbd8">{esc(c)}</text>')

# what the person gets
add('<rect class="n" x="830" y="214" width="346" height="206" rx="12"/>')
add('<text class="b" x="850" y="242" style="font-size:14px">What the person gets</text>')
gets = ["The verdict and the evidence behind every reason", "Steps that fit the case, official numbers only",
        "A signed link: a doctored screenshot cannot pass", "“I sent money, a code or my ID”: steps for each",
        "“See how we checked”: every step in a trace", "English or French, on any phone"]
for i, g in enumerate(gets):
    add(f'<circle cx="852" cy="{268 + i * 25}" r="3" fill="#f5a524"/>')
    add(f'<text class="t" x="864" y="{272 + i * 25}">{esc(g)}</text>')
line("M1091,180 L1091,212")

# evidence and memory
line("M620,420 L620,440", arrow=False)
line("M165,440 L745,440", arrow=False)
pill(310, 440, 134, "the checks read from")
for x in (165, 455, 745):
    line(f"M{x},440 L{x},468")
box(30, 470, 270, 64, "Evidence tables", ("Stop Arnaque 237, read with SQL",), cls="dt")
box(320, 470, 270, 64, "Campaign graph", ("links messages into campaigns",), cls="dt")
box(610, 470, 270, 64, "Analyst memory", ("what analysts confirmed",), cls="dt")
box(900, 470, 270, 64, "Case store", ("phone numbers masked,", "payment numbers encrypted"), cls="dt")
line("M1035,420 L1035,468")

# institutions
line("M1035,534 L1035,560", arrow=False)
line("M120,560 L1080,560", arrow=False)
pill(408, 560, 170, "also feeds the institutions")
xs = [30, 222, 414, 606, 798, 990]
inst = [
    ("Scam radar", ("what is going round this", "week, from anonymous checks")),
    ("Campaigns", ("one scam linked across", "many messages")),
    ("Analyst desk", ("open any check, number,", "campaign or alert. Roles:", "operator, regulator, analyst")),
    ("Signed public alerts", ("Ed25519 signed and", "hash-chained, none can", "be quietly edited")),
    ("Notifications", ("to fraud teams by email;", "Huawei SMN supported")),
    ("Feedback review", ("“This looks wrong” goes", "to an analyst; what they", "confirm is remembered")),
]
for x, (t, s) in zip(xs, inst):
    line(f"M{x + 90},560 L{x + 90},586")
    box(x, 588, 180, 88, t, s, cls="in", tsize=13)

add('<text class="s" x="600" y="712" text-anchor="middle">A model may add concern, but a verdict of “scam” needs hard evidence the Critic has re-counted itself.</text>')
add('<text class="s" x="600" y="732" text-anchor="middle">What analysts confirm goes back to Analyst memory and is recalled on similar messages.</text>')
add('<text class="s" x="600" y="752" text-anchor="middle">Every step of every check is written to a trace the person can open.</text>')

# moving dots
for k in range(3):
    add(f'<circle class="m" r="5" fill="#f5a524"><animateMotion dur="4.2s" begin="{k * 1.4}s" repeatCount="indefinite" path="M190,116 L226,143 L1006,150"/></circle>')
add('<circle class="m" r="4" fill="#5aa9ff"><animateMotion dur="3.4s" repeatCount="indefinite" path="M761,120 L761,88 L441,88 L441,118"/></circle>')
add('</svg>')

Path(__file__).with_name("how-it-works.svg").write_text("\n".join(out), encoding="utf-8")
print("written", W, H)
