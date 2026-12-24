"""
Generate a curated demonstration dataset for TruthShield AI covering:
  - news articles (label: 0 = trustworthy/real, 1 = suspicious/fake)
  - emails        (label: 0 = legitimate,       1 = phishing)
  - urls          (label: 0 = benign,           1 = suspicious/malicious)

The raw dataset intentionally includes:
  - Exact duplicate records and whitespace/casing variants (to demonstrate
    data cleaning & preventing train/test leakage)
  - Missing/blank text rows (to demonstrate robust preprocessing)
  - Borderline/ambiguous examples (e.g., urgent legitimate emails,
    sensational legitimate news, short clean phishing lures) so evaluation
    and error analysis surface realistic false positives and false negatives.

Note: Replace this with real public datasets (e.g. ISOT, WELFake, LIAR,
Enron/SpamAssassin, PhishTank/URLhaus) for production deployment.
"""

from __future__ import annotations

import csv
import random
from pathlib import Path

RANDOM_SEED = 42
OUTPUT_PATH = Path(__file__).parent / "data" / "truthshield_dataset.csv"


def _build_news_records(rng: random.Random) -> list[dict[str, str | int]]:
    real_subjects = [
        "The central bank",
        "The Ministry of Health",
        "A team of university researchers",
        "The national meteorological agency",
        "City transit authorities",
        "The regional water utility",
        "Economists at the research institute",
        "The public education board",
        "Marine biologists",
        "The energy regulatory commission",
        "Hospital administrators",
        "The agriculture department",
        "Cybersecurity officials",
        "The municipal planning committee",
        "Renewable energy engineers",
    ]
    real_actions = [
        "published a quarterly report detailing",
        "announced updated guidelines regarding",
        "released peer-reviewed findings on",
        "confirmed scheduled maintenance affecting",
        "approved a phased budget allocation for",
        "presented preliminary survey results covering",
        "issued a routine advisory explaining",
        "concluded a six-month audit evaluating",
        "signed a cooperative agreement supporting",
        "updated public safety documentation for",
    ]
    real_topics = [
        "regional inflation trends and household borrowing costs",
        "seasonal vaccination availability across community clinics",
        "battery recycling efficiency in electric grid storage",
        "coastal rainfall projections for the upcoming monsoon",
        "commuter rail signal upgrades along the northern corridor",
        "rural broadband infrastructure expansion milestones",
        "water reservoir capacity following winter precipitation",
        "hospital emergency room wait-time reductions",
        "crop yield variations under shifting soil temperatures",
        "solar microgrid adoption among small municipalities",
        "public library digital archive accessibility programs",
        "software vulnerability patching timelines for local agencies",
    ]
    real_closings = [
        "Officials stated the full dataset is available on the agency portal for public review.",
        "Analysts cautioned that longer-term trends will require additional quarterly observations.",
        "The committee invited public feedback during a 30-day comment period before final approval.",
        "Independent economists noted the figures remained broadly consistent with prior forecasts.",
        "According to the report, implementation will proceed in stages beginning next quarter.",
        "Spokespeople emphasized that residents can verify local schedules through official notices.",
    ]

    fake_openers = [
        "SHOCKING LEAK:",
        "EXPOSED!!",
        "URGENT WARNING:",
        "BREAKING SECRET:",
        "THEY DON'T WANT YOU TO KNOW:",
        "BOMBSHELL REPORT:",
        "100% PROVEN:",
        "MUST SHARE NOW:",
    ]
    fake_claims = [
        "Secret cabal caught replacing municipal drinking water with mind-control chemicals overnight",
        "Miracle backyard herb cures all chronic diseases in 48 hours while doctors hide the truth",
        "Government secretly preparing to freeze every citizen's bank account starting midnight Friday",
        "Billionaire insiders caught using hidden satellites to delete private messages worldwide",
        "Major supermarket chain caught selling synthetic plastic rice imported in unmarked containers",
        "Leaked memo reveals smartphones secretly emit radiation designed to erase short-term memory",
        "Banned video proves tax agencies are giving away secret cash grants to anyone who shares this post",
        "Scientists fired after discovering free perpetual energy chip suppressed by power companies",
        "Emergency alert suppressed by mainstream media warns tap water turns acidic after sunset",
        "Underground tunnel network discovered powering fake weather storms across three continents",
        "Doctors furious over simple kitchen spice that eliminates heart disease without medication",
        "Hidden clause in new law quietly cancels all mortgages if you submit this viral form today",
    ]
    fake_closings = [
        "Share this with ten friends immediately before censors delete it from the internet!",
        "Mainstream outlets refuse to report this, so wake up and spread the truth right now!",
        "Click the link below to claim the secret documents before they vanish forever!",
        "Anonymous insiders confirmed everything — do not trust official denials!",
        "Big corporations tried to bury this miracle discovery, buy the guide while it is still legal!",
    ]

    # Realistic borderline records (sensational real news & calm-toned misinformation)
    borderline_real = [
        "Breaking alert: Severe storm warning prompts emergency evacuations along coastal highway overnight, officials confirm shelters are open.",
        "Shocking audit finds city spent millions over budget on delayed bridge repair project, prompting immediate council investigation.",
        "Urgent recall issued for popular infant formula batch due to potential bacterial contamination, check lot numbers on official site.",
        "Exposed internal emails reveal manufacturing delays contributed to quarterly earnings miss, company files regulatory disclosure.",
        "Secretive startup finally unveils commercial fusion prototype test results in peer-reviewed physics journal after years of silence.",
        "Massive data breach affects millions of retail customers; company offers free credit monitoring and advises resetting passwords.",
    ]
    borderline_fake = [
        "An unverified report suggests a regional treasury office plans to replace cash with expiring digital tokens before year-end.",
        "Several anonymous forum sources claim a common household painkiller contains undisclosed metallic particles linked to memory loss.",
        "According to an unnamed former analyst, global shipping firms agreed to artificially double food prices starting next month.",
        "Observers on independent blogs argue a newly installed telecom tower frequency alters local sleep patterns nationwide.",
        "Preliminary social media notes indicate a major airline will offer lifetime free passes to passengers who repost a promotional code.",
        "A circulated PDF attributed to unnamed researchers claims drinking warm saltwater neutralizes viral infections within hours.",
    ]

    records: list[dict[str, str | int]] = []
    for _ in range(180):
        text = (
            f"{rng.choice(real_subjects)} {rng.choice(real_actions)} "
            f"{rng.choice(real_topics)}. {rng.choice(real_closings)}"
        )
        records.append({"text": text, "content_type": "news", "label": 0, "source": "curated_news_real"})

    for _ in range(180):
        text = (
            f"{rng.choice(fake_openers)} {rng.choice(fake_claims)}. "
            f"{rng.choice(fake_closings)}"
        )
        records.append({"text": text, "content_type": "news", "label": 1, "source": "curated_news_fake"})

    for text in borderline_real:
        records.append({"text": text, "content_type": "news", "label": 0, "source": "curated_news_borderline_real"})
    for text in borderline_fake:
        records.append({"text": text, "content_type": "news", "label": 1, "source": "curated_news_borderline_fake"})

    return records


def _build_email_records(rng: random.Random) -> list[dict[str, str | int]]:
    legit_subjects = [
        "Quarterly project sync notes",
        "Updated meeting agenda for Thursday",
        "Invoice #4821 attached for your records",
        "Library book return reminder",
        "Your monthly bank statement is ready",
        "Flight itinerary confirmation",
        "Sprint retrospective action items",
        "Office maintenance schedule this weekend",
        "Course syllabus update for Week 5",
        "Order shipped: tracking details inside",
    ]
    legit_bodies = [
        "Hi team, please find the summary of decisions and follow-up dates from yesterday's meeting. Let me know if I missed anything before we finalize the roadmap.",
        "Hello, your scheduled appointment is confirmed for Tuesday at 10:30 AM. If you need to reschedule, reply to this email or contact the front desk directly.",
        "Good morning, attached is the receipt for your recent subscription renewal. No action is required on your part.",
        "Hi, we updated the shared documentation with the latest deployment checklist. Feel free to leave comments in the repository pull request.",
        "Hello, reminder that the building HVAC maintenance will take place Saturday from 8 AM to 12 PM. Please shut down lab workstations beforehand.",
        "Thanks for submitting your assignment on time. Grades and written feedback will be posted to the student portal next Monday.",
    ]

    phish_subjects = [
        "URGENT: Your account will be suspended in 24 hours",
        "Immediate Action Required: Verify your banking password",
        "Final Notice: Unclaimed wire transfer of $4,850 waiting",
        "Security Alert: Suspicious login detected - confirm identity",
        "HR Payroll Update: Confirm direct deposit details now",
        "Package delivery failed - pay $2.99 customs fee",
        "You have won an exclusive gift card! Claim immediately",
        "IT Helpdesk: Mandatory mailbox upgrade expires today",
    ]
    phish_bodies = [
        "Dear valued customer, we detected unusual activity on your account. Click here immediately to verify your login credentials and SSN or access will be permanently locked: http://secure-verify-account-login.tk/update",
        "Warning! Your mailbox storage has exceeded 99%. Failure to re-enter your password within 12 hours will delete all incoming emails. Verify now at http://webmail-auth-check.xyz/login",
        "Congratulations! Your email was selected to receive a $1,000 reward voucher. Claim your prize by providing your credit card details for a small processing fee at http://claim-bonus-now.top/redeem",
        "Dear user, your parcel could not be delivered due to an unpaid $1.95 customs charge. Enter your billing information at http://track-express-fee-pay.click/pay to avoid return.",
        "From IT Security: A mandatory password reset is required immediately. Download the attached security form and reply with your current passcode or sign in via http://corp-sso-reset.info/auth",
        "Your online banking profile has been temporarily restricted. Confirm your ATM PIN and one-time verification code now to restore immediate access: http://bank-alert-secure-portal.ru/confirm",
    ]

    borderline_legit = [
        "Security notice: We noticed a new sign-in to your account from a Windows device. If this was you, no action is needed. Otherwise, visit your account settings manually to update your password.",
        "Urgent reminder: Timesheets for payroll are due by 5 PM today. Please submit through the internal employee portal as usual.",
        "Action required: Your annual benefit enrollment window closes Friday. Review your selections inside the HR dashboard when convenient.",
        "Important update: Your domain registration renews automatically next week. Log in through our official website if you wish to change payment preferences.",
    ]
    borderline_phish = [
        "Hi, I am currently in a meeting and cannot take calls. Could you quickly purchase four digital gift cards for a client and email me the redemption codes?",
        "Hello, please review the revised vendor bank account details attached and process the pending invoice wire transfer before end of day.",
        "Friendly reminder: Your shared document preview expires shortly. Re-authenticate with your work email password to keep viewing the contract.",
        "Your streaming membership payment did not go through. Update your card on file here to continue watching uninterrupted.",
    ]

    records: list[dict[str, str | int]] = []
    for _ in range(150):
        text = f"Subject: {rng.choice(legit_subjects)}. {rng.choice(legit_bodies)}"
        records.append({"text": text, "content_type": "email", "label": 0, "source": "curated_email_legit"})

    for _ in range(150):
        text = f"Subject: {rng.choice(phish_subjects)}. {rng.choice(phish_bodies)}"
        records.append({"text": text, "content_type": "email", "label": 1, "source": "curated_email_phish"})

    for text in borderline_legit:
        records.append({"text": text, "content_type": "email", "label": 0, "source": "curated_email_borderline_legit"})
    for text in borderline_phish:
        records.append({"text": text, "content_type": "email", "label": 1, "source": "curated_email_borderline_phish"})

    return records


def _build_url_records(rng: random.Random) -> list[dict[str, str | int]]:
    benign_domains = [
        "https://www.reuters.com",
        "https://apnews.com",
        "https://docs.python.org",
        "https://scikit-learn.org",
        "https://fastapi.tiangolo.com",
        "https://nextjs.org",
        "https://github.com",
        "https://www.nature.com",
        "https://www.who.int",
        "https://www.postgresql.org",
        "https://developer.mozilla.org",
        "https://www.bbc.com",
        "https://arxiv.org",
        "https://www.wikipedia.org",
    ]
    benign_paths = [
        "/articles/technology-policy-update",
        "/stable/modules/linear_model.html",
        "/tutorial/first-steps/",
        "/docs/app/building-your-application",
        "/news/world/science-report",
        "/abs/2401.01234",
        "/en-US/docs/Web/HTTP/Status",
        "/wiki/Logistic_regression",
        "/releases/2026/summary",
        "/publications/annual-health-review",
    ]

    suspicious_hosts = [
        "http://paypa1-secure-login.tk",
        "http://amaz0n-account-verify.xyz",
        "http://192.168.45.12",
        "http://micros0ft-support-auth.top",
        "http://bank-alert-update-now.click",
        "http://apple-id-locked-restore.ru",
        "http://free-crypto-bonus-claim.info",
        "http://secure-netflx-billing-check.ml",
        "http://login.verify.account.security-check.zip",
        "http://185.220.101.44",
    ]
    suspicious_paths = [
        "/wp-admin/login.php?verify=true&redirect=confirm",
        "/account/suspended/update-password?session=98127312",
        "/auth/signin/bank-confirm?token=expired_now",
        "/claim-prize/giftcard?card=required&urgent=1",
        "/webmail/reset-credentials/verify.html",
        "/billing/overdue-invoice/pay-now.php",
        "/security-alert/unlock-account?user=admin",
        "/download/invoice_update.exe",
    ]

    records: list[dict[str, str | int]] = []
    for _ in range(110):
        url = f"{rng.choice(benign_domains)}{rng.choice(benign_paths)}"
        records.append({"text": url, "content_type": "url", "label": 0, "source": "curated_url_benign"})

    for _ in range(110):
        url = f"{rng.choice(suspicious_hosts)}{rng.choice(suspicious_paths)}"
        records.append({"text": url, "content_type": "url", "label": 1, "source": "curated_url_suspicious"})

    return records


def generate_dataset(output_path: Path = OUTPUT_PATH) -> Path:
    rng = random.Random(RANDOM_SEED)
    records: list[dict[str, str | int]] = []
    records.extend(_build_news_records(rng))
    records.extend(_build_email_records(rng))
    records.extend(_build_url_records(rng))

    # Intentionally inject realistic data quality issues:
    # 1) Exact duplicates
    exact_dupes = rng.sample(records, k=65)
    records.extend([dict(r) for r in exact_dupes])

    # 2) Case / whitespace duplicates
    fuzzy_dupes = rng.sample(records[:400], k=40)
    for r in fuzzy_dupes:
        messy = f"   {str(r['text']).upper()}   " if rng.random() > 0.5 else f"  {r['text']}  \n"
        records.append(
            {
                "text": messy,
                "content_type": r["content_type"],
                "label": r["label"],
                "source": f"{r['source']}_dup_variant",
            }
        )

    # 3) Empty / whitespace-only rows
    for _ in range(12):
        records.append({"text": "   ", "content_type": "news", "label": 0, "source": "empty_row"})

    rng.shuffle(records)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["text", "content_type", "label", "source"])
        writer.writeheader()
        writer.writerows(records)

    print(f"[generate_dataset] Wrote {len(records)} raw rows to {output_path}")
    return output_path


if __name__ == "__main__":
    generate_dataset()
