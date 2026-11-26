"""ScamShield detection engine.

* Trains at startup on a built-in dataset of Indian and global scam / safe messages.
* Uses scikit-learn (TF-IDF + Logistic Regression) when it is installed and falls
  back cleanly to a pure-Python TF-IDF weighted Naive Bayes classifier otherwise.
* Adds explainable rule engines (general + a specialised Job/Internship detector)
  and the URL analyzer, then blends everything into one risk score.
"""

import logging
import math
import os
import re
from collections import Counter

import url_analyzer

logger = logging.getLogger(__name__)

try:
    if os.environ.get("SCAMSHIELD_FORCE_PURE") == "1":
        raise ImportError("pure-Python engine forced by SCAMSHIELD_FORCE_PURE")
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression

    SKLEARN_AVAILABLE = True
except Exception:  # ImportError or a broken installation
    SKLEARN_AVAILABLE = False

# --------------------------------------------------------------------------- constants
SAFE = "Safe"
PHISHING = "Phishing"
JOB = "Job/Internship Scam"
FINANCIAL = "Financial/OTP Fraud"

CATEGORIES = [SAFE, PHISHING, JOB, FINANCIAL]
MODES = ("general", "job", "url")

LOW_MAX = 35      # risk < 35  -> Low
HIGH_MIN = 70     # risk >= 70 -> High

# --------------------------------------------------------------------------- dataset
_DATASET = [
    # ------------------------------------------------------------------ Phishing
    ("Your account has been suspended. Verify your identity immediately at http://secure-login-paypal.verify-account.xyz to restore access.", PHISHING),
    ("Dear customer, unusual sign-in detected on your Microsoft account. Click here to confirm your password within 24 hours or your account will be closed.", PHISHING),
    ("Netflix: Your payment failed. Update your billing information now at http://netflix-billing-update.top to avoid cancellation.", PHISHING),
    ("Amazon Alert: Your order could not be delivered. Confirm your address and card details at http://amazon-delivery-confirm.info", PHISHING),
    ("Your Google account will be deleted. Login at http://g00gle-security.com to keep your data safe.", PHISHING),
    ("Income Tax Department: You have a pending refund of Rs 24,560. Submit your bank details at http://incometax-refund.in.net to receive it.", PHISHING),
    ("Final warning: Your Apple ID has been locked for security reasons. Verify now: http://appleid-unlock.support", PHISHING),
    ("Dear user, your mailbox storage is full. Click the link below to upgrade and avoid losing your emails. Login with your email password.", PHISHING),
    ("Instagram security team: someone tried to log in to your account. Confirm it is you by entering your password at http://instagram-help-center.click", PHISHING),
    ("Your DHL parcel is held at customs. Pay the small clearance fee of Rs 49 at http://dhl-customs-pay.link to release it.", PHISHING),
    ("Facebook copyright violation notice: your page will be removed in 12 hours unless you appeal at http://fb-appeal-center.online", PHISHING),
    ("IRS notice: You are eligible for a tax refund. Click to claim your refund and enter your social security number.", PHISHING),
    ("Dear student, your university email password expires today. Click here to reset it immediately or you will lose access to your account.", PHISHING),
    ("WhatsApp: Your account will be deactivated. Verify your phone number and 6-digit code at http://whatsapp-verify.gq", PHISHING),
    ("Security alert: your LinkedIn account has been restricted. Confirm your identity by logging in at http://linkedin-secure-verify.work", PHISHING),
    ("Your Flipkart order is on hold due to a payment mismatch. Re-enter your card details at the link below to avoid cancellation.", PHISHING),

    # ------------------------------------------------------ Job / Internship Scam
    ("Congratulations! You are selected for a work from home job. Earn Rs 5000 per day just by liking videos. Pay Rs 999 registration fee to start.", JOB),
    ("Internship offer from top MNC! No interview required. Pay a refundable security deposit of Rs 2000 to confirm your seat.", JOB),
    ("Hiring data entry operators. Earn 30000 per month from home. No experience needed. WhatsApp us now and pay Rs 500 for the training kit.", JOB),
    ("Dear candidate, your CV has been shortlisted by Amazon. To receive your offer letter, transfer Rs 1500 as processing fee.", JOB),
    ("Part time job opportunity: earn Rs 2000 to 8000 daily by rating products online. Contact our HR on Telegram immediately.", JOB),
    ("You have been selected as a Google intern. Send Aadhaar, PAN card and bank account details along with a Rs 3000 onboarding fee to this number.", JOB),
    ("Urgent requirement: 200 vacancies for typists. Salary 40000 plus bonus. Registration fee 1000 only. Limited seats, apply today.", JOB),
    ("Offer letter attached. Join our company as HR executive with salary 60000. Deposit Rs 5000 for laptop and ID card charges, refunded after one month.", JOB),
    ("Earn money online by simply forwarding messages. Guaranteed income of Rs 1000 per hour. Join our Telegram group now.", JOB),
    ("Virtual internship with certificate and stipend guaranteed. Pay Rs 799 enrollment fee and get placed in a top company without any test.", JOB),
    ("Mystery shopper job: we will send you a cheque to deposit, keep your share and wire the remainder to our agent.", JOB),
    ("Work from home typing job. Daily payment, no investment needed except Rs 300 for software activation. Message us on WhatsApp.", JOB),
    ("Your resume was viewed by a recruiter at Tata Consultancy. Send Rs 2500 for background verification to get your joining letter today.", JOB),
    ("Remote job offer abroad! High salary, free visa and tickets. Just pay the agent fee of Rs 25000 to secure your position.", JOB),
    ("HR from Infosys here. Your interview will be taken on WhatsApp chat only. Send Rs 1200 for the laptop security deposit and join tomorrow.", JOB),
    ("Fresher job: salary 75000 per month, no interview. Email your documents to hr.careers.infotech@gmail.com and pay the Rs 2000 ID card fee.", JOB),

    # ------------------------------------------------- Financial / OTP Fraud
    ("Dear customer, your SBI account will be blocked today. Update your KYC immediately by sharing the OTP sent to your mobile.", FINANCIAL),
    ("This is bank officer. Your debit card is blocked. Please share the OTP and your CVV to reactivate it.", FINANCIAL),
    ("HDFC Bank: Rs 49,999 debited from your account. If not you, call 9876543210 now and share the OTP to cancel the transaction.", FINANCIAL),
    ("Your credit card reward points worth Rs 8,540 will expire today. Click to redeem and enter your card number and OTP.", FINANCIAL),
    ("Dear user, your PAN card is not linked with your bank account. Account will be frozen. Update PAN now via link and enter OTP.", FINANCIAL),
    ("ICICI Alert: Your net banking is deactivated. Call our customer care executive and share your UPI PIN to restore services.", FINANCIAL),
    ("I accidentally sent Rs 5000 to your PhonePe. Please approve the collect request and enter your UPI PIN to return the money.", FINANCIAL),
    ("Your electricity will be disconnected tonight at 9:30 pm because bill is unpaid. Call the officer immediately on this number to update.", FINANCIAL),
    ("Congratulations, you are pre-approved for a loan of 5 lakh. Share your Aadhaar, OTP and bank account number to disburse instantly.", FINANCIAL),
    ("Dear Paytm user, KYC expired. Your wallet will be suspended in 2 hours. Download AnyDesk and share the code with our executive.", FINANCIAL),
    ("Axis Bank: suspicious transaction detected. Verify with your ATM PIN and OTP immediately to prevent account blocking.", FINANCIAL),
    ("Your SIM card will be deactivated in 24 hours due to incomplete KYC. Share the 6 digit code you receive with our agent to continue service.", FINANCIAL),
    ("Bank manager here. We need your card expiry date and OTP to process your insurance claim refund today.", FINANCIAL),
    ("Digital arrest notice: A parcel in your name contains illegal items. Stay on the video call and transfer money to the RBI safe account for verification.", FINANCIAL),
    ("Congratulations! You have won 25,00,000 in the KBC lottery. To claim your prize, pay Rs 15,000 as tax and processing charges.", FINANCIAL),
    ("You are the lucky winner of an iPhone in our Diwali lucky draw! Click here and pay shipping charges to claim.", FINANCIAL),
    ("Invest Rs 10,000 in our crypto platform and get Rs 50,000 in 7 days. Guaranteed 400 percent returns, no risk.", FINANCIAL),
    ("Bitcoin giveaway! Send 0.1 BTC to this wallet address and receive 1 BTC back instantly. Limited time offer from Elon Musk.", FINANCIAL),
    ("Your email was selected in the international Microsoft lottery. You won 1,000,000 USD. Contact our claim agent with your bank details.", FINANCIAL),
    ("Join our exclusive trading group. Our AI bot makes 20 percent profit daily. Deposit USDT now and withdraw anytime.", FINANCIAL),
    ("Double your money in 24 hours with our forex signals. Send Rs 20000 and get Rs 40000 guaranteed. Hurry, only few slots left.", FINANCIAL),
    ("Elon Musk crypto airdrop: connect your wallet and enter your seed phrase to claim free Ethereum now.", FINANCIAL),
    ("Your mobile number won 10 lakh in the WhatsApp lottery draw. Reply with your name, address and bank account to receive the prize.", FINANCIAL),
    ("Spin the wheel and win Rs 1 crore instantly! Just enter your bank details and pay Rs 99 handling fee to withdraw.", FINANCIAL),
    ("Dear winner, you have been chosen for a 500,000 pound inheritance from a deceased relative. Send your passport copy and a small clearance fee.", FINANCIAL),

    # ------------------------------------------------------------------ Safe
    ("Hi, are we still meeting for lunch tomorrow at 1 pm?", SAFE),
    ("Your OTP for login is 482910. Do not share it with anyone. It is valid for 10 minutes.", SAFE),
    ("Your Amazon order has been shipped and will arrive on Friday. Track your package in the Amazon app.", SAFE),
    ("Reminder: your dentist appointment is scheduled for Monday at 10:30 am. Reply C to confirm.", SAFE),
    ("Thanks for your payment of Rs 499. Your Netflix subscription has been renewed until next month.", SAFE),
    ("The team meeting has been moved to 3 pm in conference room B. Please bring your project updates.", SAFE),
    ("Your assignment submission for Data Structures is due on Friday. Please upload it on the college portal.", SAFE),
    ("Happy birthday! Wishing you a wonderful year ahead. Let us catch up this weekend.", SAFE),
    ("Your monthly credit card statement is now available. Log in to the official app to view it.", SAFE),
    ("Rs 1,200 debited from your account ending 4321 at Big Bazaar on 12 Nov. Available balance Rs 18,450.", SAFE),
    ("Please find attached the minutes of yesterday's project review. Let me know if I missed anything.", SAFE),
    ("Your interview with Infosys is scheduled for Tuesday at 11 am on Microsoft Teams. Please carry a copy of your resume. There is no fee for this process.", SAFE),
    ("Congratulations on your admission! Your fee receipt and joining instructions are available on the official university portal.", SAFE),
    ("Can you send me the notes from today's lecture? I missed the second half.", SAFE),
    ("Your cab is arriving in 3 minutes. Driver Ramesh, vehicle number WB 02 AB 1234.", SAFE),
    ("Dinner at home tonight? I am making pasta. Let me know if you will be late.", SAFE),
    ("Your flight 6E 214 from Kolkata to Delhi is on time. Web check-in is now open.", SAFE),
    ("Thank you for contacting customer support. Your ticket number is 88231 and we will respond within two business days.", SAFE),
    ("We have received your application for the software engineering intern position. Our recruitment team will contact you if you are shortlisted.", SAFE),
    ("Electricity bill of Rs 842 generated for October. Due date is 5 December. Pay through the official app or website.", SAFE),
    ("Exam timetable for the semester has been published. Please check the notice board or the college website.", SAFE),
    ("Your Swiggy order is on the way and will be delivered in 20 minutes.", SAFE),
    ("Security tip: Banks never ask for your OTP, PIN or password over call or message. Report suspicious messages to your bank.", SAFE),
    ("The library book you reserved is available for pickup until Saturday.", SAFE),
    ("Hey, I pushed the latest changes to the repository. Please review the pull request when you get time.", SAFE),
    ("Mom called, she wants you to call her back when you are free.", SAFE),
    ("Your Google account password was changed successfully. If this was you, no action is needed.", SAFE),
    ("Class is cancelled tomorrow because the professor is travelling. The lecture will be rescheduled next week.", SAFE),
    ("Dear candidate, we are pleased to offer you the Software Engineer role. Your offer letter and joining date are attached. No payment is required at any stage of our hiring process.", SAFE),
    ("Hi team, the placement drive at our college is on 3 December. Please register on the official placement cell portal with your college ID.", SAFE),
]

# --------------------------------------------------------------------------- text normalisation
_URL_RE = re.compile(r"(https?://\S+|www\.\S+)", re.IGNORECASE)
_MONEY_RE = re.compile(
    r"(?:rs\.?|inr|₹|\$|usd)\s?\d[\d,\.]*|\d[\d,\.]*\s?(?:rs|inr|lakh|crore|usd)",
    re.IGNORECASE,
)
_NUM_RE = re.compile(r"\d+")
_TOKEN_RE = re.compile(r"[a-z0-9_']+")

_PLACEHOLDERS = {"urltoken", "moneytoken", "numtoken"}

_STOPWORDS = {
    "the", "and", "for", "you", "your", "are", "was", "with", "this", "that", "have", "has", "will",
    "from", "our", "not", "but", "can", "all", "any", "its", "his", "her", "they", "them", "then",
    "than", "into", "out", "now", "just", "get", "got", "please", "dear", "hello", "hi", "sir", "madam",
    "to", "of", "in", "on", "at", "is", "it", "be", "as", "by", "or", "an", "we", "us", "if", "so", "do",
}


def normalize_text(text):
    """Lowercase and replace URLs, money amounts and numbers with placeholder tokens."""
    t = text.lower()
    t = _URL_RE.sub(" urltoken ", t)
    t = _MONEY_RE.sub(" moneytoken ", t)
    t = _NUM_RE.sub(" numtoken ", t)
    return t


def _tokenize(text):
    """Unigrams + bigrams from the normalised text (used by the pure-Python model)."""
    words = [w for w in _TOKEN_RE.findall(normalize_text(text)) if len(w) >= 2 or w in ("i",)]
    bigrams = [words[i] + " " + words[i + 1] for i in range(len(words) - 1)]
    return words + bigrams


# --------------------------------------------------------------------------- pure-Python model
class _PureNaiveBayes:
    """TF-IDF weighted multinomial Naive Bayes written with the standard library."""

    ALPHA = 0.4
    SCALE = 6.0

    def __init__(self):
        self.classes = []
        self.idf = {}
        self.class_counts = {}
        self.totals = {}
        self.vocab_size = 0

    def fit(self, texts, labels):
        self.classes = sorted(set(labels))
        docs = [_tokenize(t) for t in texts]
        n_docs = len(docs)
        df = Counter()
        for tokens in docs:
            df.update(set(tokens))
        self.idf = {tok: math.log((1 + n_docs) / (1 + d)) + 1.0 for tok, d in df.items()}
        self.vocab_size = len(df)
        self.class_counts = {c: Counter() for c in self.classes}
        self.totals = {c: 0.0 for c in self.classes}
        for tokens, label in zip(docs, labels):
            for tok, count in Counter(tokens).items():
                weight = (1.0 + math.log(count)) * self.idf[tok]
                self.class_counts[label][tok] += weight
                self.totals[label] += weight
        return self

    def _log_prob(self, token, cls):
        return math.log(
            (self.class_counts[cls].get(token, 0.0) + self.ALPHA)
            / (self.totals[cls] + self.ALPHA * self.vocab_size)
        )

    def predict_proba(self, text):
        counts = Counter(t for t in _tokenize(text) if t in self.idf)
        if not counts:
            return {c: 1.0 / len(self.classes) for c in self.classes}
        total_weight = 0.0
        sums = {c: 0.0 for c in self.classes}
        for tok, count in counts.items():
            weight = (1.0 + math.log(count)) * self.idf[tok]
            total_weight += weight
            for c in self.classes:
                sums[c] += weight * self._log_prob(tok, c)
        logits = {c: self.SCALE * sums[c] / total_weight for c in self.classes}
        peak = max(logits.values())
        exps = {c: math.exp(v - peak) for c, v in logits.items()}
        norm = sum(exps.values())
        return {c: exps[c] / norm for c in self.classes}

    def token_weights(self, text, category):
        """Unigram tokens that favour `category` over Safe, strongest first."""
        counts = Counter(t for t in _tokenize(text) if t in self.idf and " " not in t)
        scored = []
        for tok, count in counts.items():
            weight = (1.0 + math.log(count)) * self.idf[tok] * (
                self._log_prob(tok, category) - self._log_prob(tok, SAFE)
            )
            if weight > 0:
                scored.append((tok, weight))
        scored.sort(key=lambda item: item[1], reverse=True)
        return scored


# --------------------------------------------------------------------------- scikit-learn model
class _SklearnModel:
    """TF-IDF + Logistic Regression (used when scikit-learn is installed)."""

    def __init__(self):
        self.vectorizer = None
        self.clf = None
        self.classes = []

    def fit(self, texts, labels):
        self.vectorizer = TfidfVectorizer(preprocessor=normalize_text, ngram_range=(1, 2), sublinear_tf=True)
        matrix = self.vectorizer.fit_transform(texts)
        self.clf = LogisticRegression(max_iter=3000, C=8.0, class_weight="balanced")
        self.clf.fit(matrix, labels)
        self.classes = [str(c) for c in self.clf.classes_]
        return self

    def predict_proba(self, text):
        proba = self.clf.predict_proba(self.vectorizer.transform([text]))[0]
        return {c: float(p) for c, p in zip(self.classes, proba)}

    def token_weights(self, text, category):
        matrix = self.vectorizer.transform([text])
        if matrix.nnz == 0 or category not in self.classes:
            return []
        names = self.vectorizer.get_feature_names_out()
        coef = self.clf.coef_[self.classes.index(category)]
        coo = matrix.tocoo()
        scored = []
        for col, value in zip(coo.col, coo.data):
            term = str(names[col])
            if " " in term:
                continue
            weight = float(value * coef[col])
            if weight > 0:
                scored.append((term, weight))
        scored.sort(key=lambda item: item[1], reverse=True)
        return scored


# --------------------------------------------------------------------------- model wrapper
class ScamModel:
    def __init__(self):
        self.engine_name = ""
        self.cv_accuracy = None
        self.train_size = 0
        self._model = None

    @staticmethod
    def _new_model():
        return _SklearnModel() if SKLEARN_AVAILABLE else _PureNaiveBayes()

    def train(self):
        texts = [t for t, _ in _DATASET]
        labels = [l for _, l in _DATASET]
        self.train_size = len(texts)
        self.engine_name = (
            "scikit-learn (TF-IDF + Logistic Regression)"
            if SKLEARN_AVAILABLE
            else "pure-Python (TF-IDF weighted Naive Bayes)"
        )
        self.cv_accuracy = self._cross_validate(texts, labels, folds=4)
        self._model = self._new_model().fit(texts, labels)
        logger.info("Engine: %s | samples=%d | cv_accuracy=%s", self.engine_name, self.train_size, self.cv_accuracy)
        return self

    def _cross_validate(self, texts, labels, folds):
        """Deterministic stratified k-fold accuracy (round-robin assignment per class)."""
        try:
            fold_of = {}
            per_class_counter = Counter()
            for idx, label in enumerate(labels):
                fold_of[idx] = per_class_counter[label] % folds
                per_class_counter[label] += 1
            correct = 0
            total = 0
            for fold in range(folds):
                train_x = [texts[i] for i in range(len(texts)) if fold_of[i] != fold]
                train_y = [labels[i] for i in range(len(texts)) if fold_of[i] != fold]
                model = self._new_model().fit(train_x, train_y)
                for i in range(len(texts)):
                    if fold_of[i] == fold:
                        probs = model.predict_proba(texts[i])
                        correct += int(max(probs, key=probs.get) == labels[i])
                        total += 1
            return round(correct / total, 4) if total else None
        except Exception as exc:  # never block startup because of the metric
            logger.warning("Cross-validation skipped: %s", exc)
            return None

    def predict_proba(self, text):
        probs = self._model.predict_proba(text)
        for category in CATEGORIES:
            probs.setdefault(category, 0.0)
        return probs

    def token_weights(self, text, category):
        return self._model.token_weights(text, category)

    def info(self):
        return {
            "engine": self.engine_name,
            "sklearn_available": SKLEARN_AVAILABLE,
            "training_samples": self.train_size,
            "categories": CATEGORIES,
            "cross_validation_accuracy": self.cv_accuracy,
        }


_MODEL = None


def get_model():
    global _MODEL
    if _MODEL is None:
        _MODEL = ScamModel().train()
    return _MODEL


def warm_up():
    """Train the model eagerly (called once at application startup)."""
    return get_model().info()


# --------------------------------------------------------------------------- rule engines
_WARNING_RE = re.compile(
    r"\b(do not|don't|dont|never|will not|won't|should not|shouldn't)\s+(share|disclose|give|tell|ask|reveal|provide)\b",
    re.IGNORECASE,
)
_NO_FEE_RE = re.compile(
    r"\b(no|zero|without|never charge|do not charge|don't charge|not charge|free of|not ask for)\b[^.\n]{0,40}\b(fee|fees|charges?|deposit|payment|money)\b",
    re.IGNORECASE,
)
_JOB_CONTEXT_RE = re.compile(
    r"\b(job|jobs|intern|internship|hiring|vacanc\w*|recruit\w*|offer letter|work from home|wfh|hr|salary|stipend|placement|joining|resume|cv|shortlisted|interview)\b",
    re.IGNORECASE,
)
_FRESHER_RE = re.compile(
    r"\b(fresher|freshers|intern|interns|internship|trainee|no experience|without experience|any graduate|12th pass|students?|entry[- ]level)\b",
    re.IGNORECASE,
)
_EASY_WORK_RE = re.compile(
    r"\b(no experience|without experience|any qualification|12th pass|simple (work|task|tasks)|work from home|wfh|part[- ]time|data entry|typing|home based|online work|just by)\b",
    re.IGNORECASE,
)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_FREE_EMAIL_DOMAINS = {
    "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.in", "yahoo.in", "ymail.com", "outlook.com",
    "hotmail.com", "live.com", "rediffmail.com", "aol.com", "protonmail.com", "proton.me", "mail.com",
    "zoho.com", "icloud.com",
}
_HR_LOCAL_RE = re.compile(r"(hr|career|recruit|job|hiring|talent|placement|offer|intern|joining|hire)", re.IGNORECASE)

# (id, regex, weight, category, explanation, skipped_when_message_warns_against_sharing)
_GENERAL_RULES = [
    (
        "credential_request",
        re.compile(r"\b(share|send|enter|provide|tell|give|confirm|verify|submit|type)\b[^.\n]{0,45}\b(otp|upi pin|atm pin|pin|cvv|password|passcode|card number|expiry date|seed phrase|one[- ]time (?:password|code))\b", re.IGNORECASE),
        55, FINANCIAL, "Asks you to share a secret such as an OTP, PIN, CVV, password or card detail. Genuine banks never ask for these.", True,
    ),
    (
        "otp_sent_to_mobile",
        re.compile(r"\b(sharing|share)\b[^.\n]{0,20}\bthe\s+(otp|code)\b|\b(\d[\- ]?digit|6 digit)\s+code\b[^.\n]{0,40}\b(share|send|tell|agent|executive)\b", re.IGNORECASE),
        30, FINANCIAL, "Requests a verification code that was sent to your phone.", True,
    ),
    (
        "account_threat",
        re.compile(r"\b(account|card|sim|wallet|net ?banking|kyc|page|mailbox|apple id|number)\b[^.\n]{0,50}\b(blocked|suspended|deactivated|frozen|locked|restricted|disconnected|closed|deleted|removed)\b|\bwill be (blocked|suspended|deactivated|locked|frozen|disconnected|deleted|closed|removed)\b", re.IGNORECASE),
        35, FINANCIAL, "Threatens to block, suspend or delete your account or service to scare you into acting.", False,
    ),
    (
        "kyc_update",
        re.compile(r"\b(kyc|pan)\b[^.\n]{0,45}\b(update|updated|expired|expire|pending|verify|verification|link|linked|incomplete)\b", re.IGNORECASE),
        30, FINANCIAL, "Uses a KYC / PAN update excuse, a very common banking scam hook.", False,
    ),
    (
        "remote_access",
        re.compile(r"\b(anydesk|teamviewer|quicksupport|screen ?share|remote access|rustdesk)\b", re.IGNORECASE),
        55, FINANCIAL, "Asks you to install a remote-access app, which lets scammers control your phone and bank apps.", False,
    ),
    (
        "authority_threat",
        re.compile(r"\b(digital arrest|safe account|cbi officer|cbi|customs (?:officer|department)|police officer|arrest warrant|narcotics)\b", re.IGNORECASE),
        55, FINANCIAL, "Impersonates a government authority and pressures you to transfer money.", False,
    ),
    (
        "upi_collect",
        re.compile(r"\b(approve the collect request|accept the collect request|accidentally (sent|transferred)|enter your upi pin to (receive|return))\b", re.IGNORECASE),
        50, FINANCIAL, "Classic UPI refund trick: approving a collect request or entering your PIN sends money out of your account.", False,
    ),
    (
        "prize_claim",
        re.compile(r"\b(you have won|you won|you are the (lucky )?winner|lucky (winner|draw)|lottery|jackpot|giveaway|airdrop|prize money|claim your prize|won \d[\d,\.]* ?(lakh|crore|usd|rs))\b", re.IGNORECASE),
        45, FINANCIAL, "Claims you won a lottery, prize or giveaway you never entered.", False,
    ),
    (
        "easy_money",
        re.compile(r"\b(guaranteed (returns?|profit|income|earnings?)|double your money|no risk|\d+ ?x returns?|\d+ ?percent (profit|returns?)|\d+% (profit|returns?)|risk[- ]free|insider (tips?|information))\b", re.IGNORECASE),
        45, FINANCIAL, "Promises guaranteed or unrealistic investment returns.", False,
    ),
    (
        "crypto_transfer",
        re.compile(r"\b(bitcoin|btc|usdt|ethereum|crypto(currency)?|wallet address|connect your wallet|seed phrase)\b", re.IGNORECASE),
        25, FINANCIAL, "Involves cryptocurrency transfers or wallet access, often used to make scam payments untraceable.", False,
    ),
    (
        "upfront_payment",
        re.compile(r"\b(pay|transfer|deposit|send|remit)\b[^.\n]{0,40}(?:rs\.?|inr|₹|\$)\s?\d[\d,]*|\b(clearance|handling|shipping|delivery|processing|tax|claim) (?:fee|fees|charges?)\b", re.IGNORECASE),
        30, FINANCIAL, "Asks you to pay money upfront before you receive anything.", False,
    ),
    (
        "sensitive_documents",
        re.compile(r"\b(aadhaar|aadhar|pan card|passport copy|passport|bank account (?:number|details)|account number|social security(?: number)?|date of birth)\b", re.IGNORECASE),
        28, FINANCIAL, "Asks for sensitive identity or bank documents.", True,
    ),
    (
        "verify_identity",
        re.compile(r"\b(verify|confirm|validate|update) your (identity|account|email|password|login|details|information|address|card|billing)\b|\bre-?enter your (card|password|details)\b", re.IGNORECASE),
        35, PHISHING, "Asks you to verify or re-enter account details, the core phishing tactic.", False,
    ),
    (
        "unusual_activity",
        re.compile(r"\b(unusual|suspicious|unauthori[sz]ed) (sign-?in|log-?in|activity|transaction|access|attempt)|someone tried to (log|sign) ?in\b", re.IGNORECASE),
        30, PHISHING, "Uses a fake 'suspicious activity' alert to make you panic.", False,
    ),
    (
        "password_expiry",
        re.compile(r"\bpassword (expires?|expired|reset|has expired)\b|\bmailbox storage is full\b|\bstorage (is )?full\b", re.IGNORECASE),
        30, PHISHING, "Uses a fake password-expiry or mailbox-full notice to harvest logins.", False,
    ),
    (
        "parcel_hold",
        re.compile(r"\b(parcel|package|shipment|delivery|order)\b[^.\n]{0,50}\b(held|customs|could not be delivered|undelivered|clearance|on hold|returned)\b", re.IGNORECASE),
        35, PHISHING, "Fake parcel / delivery problem that asks for a fee or card details.", False,
    ),
    (
        "refund_claim",
        re.compile(r"\b(refund|tax refund|cashback)\b[^.\n]{0,50}\b(claim|eligible|pending|credit|submit)\b|\b(eligible for|claim your)\b[^.\n]{0,20}\brefund\b", re.IGNORECASE),
        30, PHISHING, "Offers a refund you did not expect and asks for details to receive it.", False,
    ),
    (
        "click_link",
        re.compile(r"\b(click|tap|open|visit|follow|login at|log in at|sign in at)\b[^.\n]{0,25}\b(here|link|below|http|www)\b", re.IGNORECASE),
        18, PHISHING, "Pushes you to click a link instead of using the official app or website.", False,
    ),
    (
        "urgency",
        re.compile(r"\b(immediately|urgent(ly)?|within \d+ ?(hours?|hrs?|minutes?|mins?)|in \d+ ?(hours?|hrs?|minutes?)|today only|final warning|last chance|act now|hurry|limited (time|seats|slots)|expires? today|asap|right now)\b", re.IGNORECASE),
        15, None, "Uses urgency or time pressure so you act before thinking.", False,
    ),
]

_JOB_RULES = [
    (
        "fee_registration",
        re.compile(r"\b(registration|processing|security|refundable|enrol?l?ment|onboarding|training|activation|verification|background|document|documentation|joining|kit|agent|software|course|certificate|placement|interview)\s+(fee|fees|deposit|charges?|amount|cost)\b|\b(refundable|security)\s+deposit\b|\bdeposit\b[^.\n]{0,25}(?:rs\.?|inr|₹)\s?\d", re.IGNORECASE),
        55, JOB, "Asks for a registration, security, training or processing fee. Genuine employers never charge candidates.", False,
    ),
    (
        "fee_laptop",
        re.compile(r"\b(laptop|id ?card|uniform|kit|equipment|courier)\b[^.\n]{0,40}\b(fee|fees|charges?|deposit|amount|payment|cost)\b|\b(fee|charges?|deposit|payment)\b[^.\n]{0,30}\b(laptop|id ?card|uniform|equipment)\b", re.IGNORECASE),
        55, JOB, "Asks you to pay for a laptop, ID card or equipment. Real companies provide these free of cost.", False,
    ),
    (
        "pay_to_secure",
        re.compile(r"\b(pay|transfer|send|deposit)\b[^.\n]{0,60}\b(to (confirm|secure|book|reserve|get)|for (the )?(training|kit|laptop|registration|verification|joining|seat|offer))\b", re.IGNORECASE),
        45, JOB, "Asks for payment to confirm or secure a job or seat.", False,
    ),
    (
        "whatsapp_hr",
        re.compile(r"\b(interview|hr|recruiter|hiring manager|selection|shortlist\w*|offer letter|joining)\b[^.\n]{0,60}\b(whatsapp|telegram|signal|chat only|text only)\b|\b(whatsapp|telegram)\b[^.\n]{0,60}\b(interview|hr\b|recruiter|offer letter|joining)\b|\b(chat|text|whatsapp|telegram) interview\b", re.IGNORECASE),
        40, JOB, "Interview or HR contact happens only on WhatsApp / Telegram instead of an official company channel.", False,
    ),
    (
        "hr_free_mail_mention",
        re.compile(r"\b(hr|recruiter|hiring|careers?)\b[^.\n]{0,50}\b(gmail|yahoo|hotmail|rediffmail|outlook)\b", re.IGNORECASE),
        35, JOB, "HR contact uses a free email service (Gmail / Yahoo etc.) instead of a company email domain.", False,
    ),
    (
        "no_interview",
        re.compile(r"\b(no interview|without (any )?interview|direct (selection|joining|offer)|instant (offer|joining|selection|job)|selected without|no (test|exam) (required|needed)|100% placement|guaranteed (job|placement|selection|internship))\b", re.IGNORECASE),
        45, JOB, "Promises a job or internship without any real interview or selection process.", False,
    ),
    (
        "task_earning",
        re.compile(r"\b(like (videos|posts|pages)|rat(e|ing) products|forward(ing)? messages|subscribe to (channels|youtube)|captcha|copy paste|watch videos and earn|review products and earn|task[- ]based|youtube likes)\b", re.IGNORECASE),
        42, JOB, "Pays large sums for trivial online tasks, a typical task-scam setup.", False,
    ),
    (
        "cheque_wire",
        re.compile(r"\b(send you a cheque|deposit (the|a) cheque|wire the (remainder|balance|rest)|keep your share)\b", re.IGNORECASE),
        55, JOB, "Fake cheque overpayment trick: you are asked to wire money back before the cheque bounces.", False,
    ),
    (
        "payment_channel",
        re.compile(r"\b(pay (via|through|on) (upi|gpay|google pay|phonepe|paytm)|send (money )?to (this )?(upi|account|number)|upi id)\b", re.IGNORECASE),
        28, JOB, "Wants payment through a personal UPI ID or account.", False,
    ),
    (
        "visa_abroad",
        re.compile(r"\b(free visa|visa (and|&) (air )?tickets?|job abroad|overseas job|gulf job)\b", re.IGNORECASE),
        28, JOB, "Offers an overseas job with free visa and tickets, a common trafficking and advance-fee trick.", False,
    ),
    (
        "selected_unasked",
        re.compile(r"\b(you have been selected|you are selected|congratulations[^.\n]{0,25}selected|your (cv|resume) (has been|was) (shortlisted|selected|viewed))\b", re.IGNORECASE),
        18, JOB, "Says you were selected or shortlisted for a job you may never have applied for.", False,
    ),
    (
        "job_documents",
        re.compile(r"\b(aadhaar|aadhar|pan card|passport|bank account (?:number|details)|account number|photo id|marksheets?)\b", re.IGNORECASE),
        32, JOB, "Asks for identity or bank documents before any formal offer.", True,
    ),
    (
        "job_urgency",
        re.compile(r"\b(apply (today|now|immediately)|limited (seats|vacancies|slots|positions)|only \d+ (seats|vacancies|slots|positions)|few (seats|vacancies|slots) (left|remaining)|offer (is )?valid (till|until|for)|confirm (your seat )?(within|today|immediately)|(join|reply|respond) (immediately|today|within)|last date (is )?today|hurry|urgent(ly)?|immediate joining|seats are filling|today itself)\b", re.IGNORECASE),
        22, JOB, "Uses urgency tactics to rush you into joining.", False,
    ),
]

_AMOUNT_PERIOD_RE = re.compile(
    r"(?P<cur>(?:rs\.?|inr|₹)\s?)?(?P<num>\d{1,3}(?:,\d{2,3})+|\d+(?:\.\d+)?)\s?(?P<unit>k|lakhs?|lpa)?\s*(?:rs\.?|inr|₹)?\s*(?:/|per\s+|a\s+|every\s+|each\s+|-)?\s?(?P<per>day|daily|hour|hr|week|weekly|month|monthly|mo|year|annum|pa|yearly)\b",
    re.IGNORECASE,
)
_SALARY_WORD_RE = re.compile(
    r"\b(?:salary|stipend|package|ctc|income|earn(?:ing)?s?|pay)\b\s*(?:of|upto|up to|is|:|-)?\s*(?P<cur>(?:rs\.?|inr|₹)\s?)?(?P<num>\d{1,3}(?:,\d{2,3})+|\d+(?:\.\d+)?)\s?(?P<unit>k|lakhs?|lpa)?",
    re.IGNORECASE,
)


def _union(weights):
    """Probabilistic OR of rule weights (each 0-100) -> combined 0-100 score."""
    remaining = 1.0
    for w in weights:
        remaining *= 1.0 - min(max(w, 0), 100) / 100.0
    return 100.0 * (1.0 - remaining)


def _to_monthly(number, unit, per):
    value = float(number.replace(",", ""))
    unit = (unit or "").lower()
    per = (per or "").lower()
    if unit == "k":
        value *= 1000
    elif unit in ("lakh", "lakhs", "lpa"):
        value *= 100000
    if unit == "lpa" or per in ("year", "annum", "pa", "yearly"):
        return value / 12.0, value
    if per in ("day", "daily"):
        return value * 26.0, value
    if per in ("hour", "hr"):
        return value * 8.0 * 26.0, value * 8.0
    if per in ("week", "weekly"):
        return value * 4.3, value
    return value, value


def _salary_hit(text, job_mode):
    """Detect unrealistic pay for fresher / easy work. Returns a hit dict or None."""
    fresher = bool(_FRESHER_RE.search(text))
    easy = bool(_EASY_WORK_RE.search(text))
    candidates = []
    for pattern, explicit_period in ((_AMOUNT_PERIOD_RE, True), (_SALARY_WORD_RE, False)):
        for m in pattern.finditer(text):
            per = m.group("per") if explicit_period else None
            monthly, base = _to_monthly(m.group("num"), m.group("unit"), per)
            has_pay_word = explicit_period or True
            if not explicit_period and (m.group("unit") or "").lower() not in ("lpa", "k", "lakh", "lakhs") and monthly < 1000:
                continue
            candidates.append((m.start(), m.end(), monthly, base, (per or "").lower(), (m.group("unit") or "").lower()))

    best = None
    for start, end, monthly, base, per, unit in candidates:
        weight = 0
        message = ""
        if per in ("day", "daily") and base >= 1500:
            weight, message = 45, "Promises very high daily earnings, which is unrealistic for simple online work."
        elif per in ("hour", "hr") and base * 1.0 >= 150 * 8 and (easy or job_mode):
            weight, message = 40, "Promises very high hourly earnings for easy work."
        elif monthly >= 60000 and (easy or fresher):
            weight, message = 40, "Salary is unrealistically high for a fresher or no-experience role."
        elif monthly >= 25000 and re.search(r"\b(no experience|without experience|any qualification|12th pass|simple (work|task|tasks)|just by)\b", text, re.IGNORECASE):
            weight, message = 28, "Offers high pay with no experience or qualification required."
        elif unit == "lpa" and monthly * 12 >= 1200000 and fresher:
            weight, message = 40, "Package is unrealistically high for a fresher or intern."
        if weight and (best is None or weight > best[0]):
            best = (weight, message, start, end)
    if best is None:
        return None
    weight, message, start, end = best
    return {"id": "unrealistic_pay", "weight": weight, "category": JOB, "explanation": message, "spans": [(start, end)]}


def _free_email_hits(text, job_mode):
    hits = []
    job_context = bool(_JOB_CONTEXT_RE.search(text))
    for m in _EMAIL_RE.finditer(text):
        email = m.group(0)
        local, _, domain = email.rpartition("@")
        domain = domain.lower().rstrip(".")
        if domain not in _FREE_EMAIL_DOMAINS:
            continue
        hr_like = bool(_HR_LOCAL_RE.search(local))
        if hr_like and (job_context or job_mode):
            hits.append({"id": "free_email_hr", "weight": 45, "category": JOB,
                         "explanation": f"HR / recruiter email ({email}) uses a free {domain} address instead of a company domain.",
                         "spans": [(m.start(), m.end())]})
        elif job_mode and job_context:
            hits.append({"id": "free_email_job", "weight": 32, "category": JOB,
                         "explanation": f"The contact email ({email}) is a free {domain} address; real employers write from company domains.",
                         "spans": [(m.start(), m.end())]})
    return hits


def _run_rules(text, rules, skip_secret_rules, suppress_fee_rules):
    hits = []
    for rule_id, pattern, weight, category, explanation, secret_rule in rules:
        if secret_rule and skip_secret_rules:
            continue
        if suppress_fee_rules and rule_id in ("fee_registration", "fee_laptop", "pay_to_secure", "upfront_payment"):
            continue
        spans = [(m.start(), m.end()) for m in pattern.finditer(text)][:3]
        if spans:
            hits.append({"id": rule_id, "weight": weight, "category": category, "explanation": explanation, "spans": spans})
    return hits


# --------------------------------------------------------------------------- highlights
def _drop_contained(spans):
    """Remove spans fully contained in another span and sort by position."""
    unique = sorted(set(spans), key=lambda s: (s[0], -(s[1] - s[0])))
    kept = []
    for start, end in unique:
        if any(ks <= start and end <= ke and (ks, ke) != (start, end) for ks, ke in unique):
            continue
        kept.append((start, end))
    return kept


def _ml_token_spans(text, model, category, limit=4):
    spans = []
    taken = 0
    for token, _weight in model.token_weights(text, category):
        if token in _PLACEHOLDERS or token in _STOPWORDS or len(token) < 4:
            continue
        match = re.search(r"(?<![A-Za-z0-9])" + re.escape(token) + r"(?![A-Za-z0-9])", text, re.IGNORECASE)
        if match:
            spans.append((match.start(), match.end()))
            taken += 1
            if taken >= limit:
                break
    return spans


def _risk_level(score):
    if score < LOW_MAX:
        return "Low"
    if score < HIGH_MIN:
        return "Medium"
    return "High"


_RECOMMENDATIONS = {
    "Low": "No strong scam signals were found. Still, only act on messages through official apps or websites.",
    "Medium": "Be careful. Do not click links, share codes or make payments until you verify the sender through an official channel.",
    "High": "Do not reply, click links, pay anything or share OTPs / documents. Block the sender and report it at cybercrime.gov.in or call 1930 (India).",
}



_RECOMMENDATION_LISTS = {
    "Low": [
        "No strong scam signals were found, but that does not guarantee the message is safe.",
        "Only act on messages through official apps or websites.",
    ],
    "Medium": [
        "Do not click links, share codes or make payments until you verify the sender through an official channel.",
        "Contact the organisation using contact details you find independently.",
    ],
    "High": [
        "Do not reply, click links, pay anything or share OTPs / documents.",
        "Block the sender and report it at cybercrime.gov.in or call 1930 (India).",
        "Never share a password, PIN or OTP, even with someone claiming to be from your bank.",
    ],
}


def _label_from_id(rule_id):
    return str(rule_id).replace("_", " ").strip().capitalize()


def _build_findings(text, hits, urls, ml_note=None):
    """Structured findings the frontend renders: label, detail, points, matched text."""
    findings = []
    for h in sorted(hits, key=lambda item: -item["weight"]):
        matched = text[h["spans"][0][0]:h["spans"][0][1]] if h.get("spans") else None
        findings.append({
            "id": h["id"], "label": _label_from_id(h["id"]), "detail": h["explanation"],
            "points": int(round(h["weight"])), "matchedText": matched,
        })
    for u in urls:
        if u["url_reasons"]:
            findings.append({
                "id": "url_" + re.sub(r"\W+", "_", u["host"]), "label": "Link check: " + u["host"],
                "detail": "; ".join(u["url_reasons"]), "points": int(u["url_score"]),
                "matchedText": u["url"] if u["url"] in text else None,
            })
    if ml_note:
        findings.append({"id": "ml_match", "label": "Similar to known scams", "detail": ml_note,
                         "points": 0, "matchedText": None})
    return findings

# --------------------------------------------------------------------------- main entry points
def _analyze_url_mode(text):
    info = url_analyzer.analyze_input(text)
    if not info["urls"]:
        raise ValueError("No URL was found in the input. Paste a link such as https://example.com/login.")

    score = int(info["url_score"])
    signals = set()
    highlight_spans = []
    for u in info["urls"]:
        signals.update(u["signals"])
        base = u["start"]
        for piece in u["url_highlights"]:
            idx = text.find(piece, base, u["end"])
            if idx >= 0:
                highlight_spans.append((idx, idx + len(piece)))

    if score < LOW_MAX:
        category = SAFE
    elif "job" in signals:
        category = JOB
    elif "bank" in signals:
        category = FINANCIAL
    else:
        category = PHISHING

    spans = _drop_contained(highlight_spans)
    level = _risk_level(score)
    return {
        "mode": "url",
        "risk_score": score,
        "risk_level": level,
        "category": category,
        "highlighted_tokens": _unique([text[s:e] for s, e in spans]),
        "highlight_spans": [{"start": s, "end": e, "text": text[s:e]} for s, e in spans],
        "explanations": list(info["url_reasons"]),
        "recommendation": _RECOMMENDATIONS[level],
        "url_score": score,
        "url_reasons": list(info["url_reasons"]),
        "urls": [
            {k: u[k] for k in ("url", "host", "registered_domain", "url_score", "url_reasons", "signals", "is_official_domain")}
            for u in info["urls"]
        ],
        "ml": None,
        "rule_score": 0,
        "findings": _build_findings(text, [], info["urls"]),
        "recommendations": list(_RECOMMENDATION_LISTS[level]),
    }


def _unique(items):
    seen = set()
    out = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def analyze(text, mode="general"):
    """Analyze `text` and return the full ScamShield result dict.

    mode: "general" (any message), "job" (job / internship offer) or "url".
    Raises ValueError for unsupported modes or when mode="url" finds no URL.
    """
    mode = (mode or "general").strip().lower()
    if mode not in MODES:
        raise ValueError(f"Unsupported mode '{mode}'. Use one of: {', '.join(MODES)}.")
    if not isinstance(text, str) or not text.strip():
        raise ValueError("Text must be a non-empty string.")

    if mode == "url":
        return _analyze_url_mode(text)

    model = get_model()
    job_mode = mode == "job"
    probs = model.predict_proba(text)
    ml_risk = (1.0 - probs.get(SAFE, 0.0)) * 100.0

    warns_against_sharing = bool(_WARNING_RE.search(text))
    no_fee_statement = bool(_NO_FEE_RE.search(text))
    job_context = bool(_JOB_CONTEXT_RE.search(text))

    hits = _run_rules(text, _GENERAL_RULES, warns_against_sharing, no_fee_statement and job_context)
    if job_mode or job_context:
        hits += _run_rules(text, _JOB_RULES, warns_against_sharing, no_fee_statement)
        salary = _salary_hit(text, job_mode)
        if salary:
            hits.append(salary)
        hits += _free_email_hits(text, job_mode)

    # De-duplicate near-identical hits (general upfront payment vs job fee rules).
    if any(h["id"] in ("fee_registration", "fee_laptop", "pay_to_secure") for h in hits):
        hits = [h for h in hits if h["id"] != "upfront_payment"]

    rule_score = _union([h["weight"] for h in hits])
    high, low = max(ml_risk, rule_score), min(ml_risk, rule_score)
    risk = 0.65 * high + 0.35 * low

    url_info = url_analyzer.analyze_text_urls(text)
    url_score = int(url_info["url_score"])
    if url_info["urls"]:
        risk = max(risk, 0.85 * url_score)
        if risk >= LOW_MAX and url_score >= LOW_MAX:
            risk += 8
    risk_score = int(max(0, min(100, round(risk))))
    level = _risk_level(risk_score)

    # ---- category
    if risk_score < LOW_MAX:
        category = SAFE
    else:
        cat_scores = {c: probs.get(c, 0.0) * 100.0 for c in (PHISHING, JOB, FINANCIAL)}
        for h in hits:
            if h["category"] in cat_scores:
                cat_scores[h["category"]] += h["weight"]
        if url_score >= LOW_MAX:
            cat_scores[PHISHING] += 0.4 * url_score
        if job_mode:
            cat_scores[JOB] += 15
        category = max(cat_scores, key=cat_scores.get)

    # ---- highlights (always exact substrings of the user's text)
    spans = []
    for h in hits:
        spans.extend(h["spans"])
    for u in url_info["urls"]:
        if u["url_score"] >= LOW_MAX:
            spans.append((u["start"], u["end"]))
    if risk_score >= LOW_MAX:
        spans.extend(_ml_token_spans(text, model, category if category != SAFE else FINANCIAL))
    spans = _drop_contained(spans)

    # ---- explanations
    explanations = []
    for h in sorted(hits, key=lambda item: -item["weight"]):
        if h["explanation"] not in explanations:
            explanations.append(h["explanation"])
    for reason in url_info["url_reasons"]:
        if url_info["url_score"] >= 10:
            entry = "Link check: " + reason
            if entry not in explanations:
                explanations.append(entry)
    top_ml = max((c for c in (PHISHING, JOB, FINANCIAL)), key=lambda c: probs.get(c, 0.0))
    if risk_score >= LOW_MAX and probs.get(top_ml, 0.0) >= 0.35:
        explanations.append(
            f"The wording closely matches known {top_ml} messages ({round(probs[top_ml] * 100)}% model confidence)."
        )
    if warns_against_sharing:
        explanations.append("The message warns you not to share codes or PINs, which is typical of genuine alerts.")
    if not explanations:
        explanations.append("No scam patterns, risky links or pressure tactics were detected.")

    return {
        "mode": mode,
        "risk_score": risk_score,
        "risk_level": level,
        "category": category,
        "highlighted_tokens": _unique([text[s:e] for s, e in spans]),
        "highlight_spans": [{"start": s, "end": e, "text": text[s:e]} for s, e in spans],
        "explanations": explanations,
        "recommendation": _RECOMMENDATIONS[level],
        "url_score": url_score,
        "url_reasons": list(url_info["url_reasons"]),
        "urls": [
            {k: u[k] for k in ("url", "host", "registered_domain", "url_score", "url_reasons", "signals", "is_official_domain")}
            for u in url_info["urls"]
        ],
        "ml": {
            "engine": model.engine_name,
            "ml_risk": round(ml_risk, 1),
            "probabilities": {c: round(probs.get(c, 0.0), 4) for c in CATEGORIES},
        },
        "rule_score": round(rule_score, 1),
        "findings": _build_findings(
            text, hits, url_info["urls"],
            f"Wording resembles known {top_ml} messages ({round(probs[top_ml] * 100)}% model confidence)."
            if risk_score >= LOW_MAX and probs.get(top_ml, 0.0) >= 0.35 else None,
        ),
        "recommendations": list(_RECOMMENDATION_LISTS[level]),
    }
