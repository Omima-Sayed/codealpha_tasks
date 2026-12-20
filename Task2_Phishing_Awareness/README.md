# Phishing Awareness Training

CodeAlpha Cyber Security Internship, Task 02.
Omima Sayed, December 2026.

A 20 minute staff awareness session: how phishing works, how to spot it in a single message, and what to do in the first fifteen minutes after a click.

## Files

| File | What it is |
| --- | --- |
| `Phishing_Awareness_Training.pptx` | The deck. 27 slides, 16:9, speaker notes on every slide. |
| `Phishing_Awareness_Training.pdf` | The same deck exported to PDF. |
| `preview/` | One PNG per slide, for a quick look without opening PowerPoint. |

## Slide map

**Opening**
1. Cover
2. Premise: you will not be hacked, you will be invited in
3. Contents: the four parts

**Part one: understanding the attack (4 to 7)**
4. Part divider
5. What phishing actually is
6. Why it works on careful people: urgency, authority, fear, curiosity, helpfulness
7. The five stage attack chain, and the stage the reader controls

**Part two: know the types (8 to 12)**
8. Part divider
9. Seven types, one line each
10. Mass phishing against targeted phishing
11. Smishing and vishing, shown on a phone
12. Attacker in the middle: the session cookie is what gets stolen

**Part three: spot it in the message (13 to 20)**
13. Part divider
14. Anatomy of a phishing email, five markers
15. Check one: the sender address
16. Check two: the link, read from the right
17. Check three: attachments
18. Check four: pressure and the ask
19. Worked example: the CEO gift card request
20. Worked example: the invoice that changed bank details

**Part four: respond correctly (21 to 27)**
21. Part divider
22. The first fifteen minutes
23. Reporting, and what the SOC does with it
24. Do and do not, on one dark slide
25. The ten second check: sender, link, attachment, ask
26. Appendix: how the report runs through the six investigation phases
27. Close

Slide 26 is the technical bridge. It condenses the *Phishing Investigation Playbook* (v1.0) so the audience sees where their report goes after they send it. The body of the deck stays non technical on purpose.

## Design notes

- Palette: warm paper `#F5F0E6`, ink `#0E1216`, one signal red `#B23A2E`, amber `#C08A2E` for the warning moments. No corporate blue.
- Type: Georgia for headings, Arial for body and labels, Courier New for raw mail headers and URLs. All three ship with Windows, so nothing reflows or asks to install a font.
- Every visual is built from native PowerPoint shapes and text boxes: the email mockups, the phone, the attack chain, the attacker in the middle diagram, the before and after domain. Nothing is a pasted image, so every label, colour and position stays editable.
- Speaker notes are written to be said out loud, not read off the slide. Notes carry the teaching points, the examples to say, and the timing cues.
- No statistics are quoted anywhere in the deck. Every claim is a mechanism or a behaviour, so nothing needs a source line or goes stale.

## Rebuilding

The deck was generated with `python-pptx` from the scripts in `../deck/` (`design.py` for the shared layout and palette, `slides_a.py` to `slides_d.py` for the slides, `build.py` to assemble). Run `python3 build.py out/deck.pptx` inside that folder, then convert with LibreOffice for the PDF and `pdftoppm` for the previews.
