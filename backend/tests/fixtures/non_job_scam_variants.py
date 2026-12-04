"""
Paraphrased, Hindi-English (Hinglish), and OCR-noisy test variants for every non-job scam type,
plus additional genuine transactional control messages.
"""

SCAM_TYPE_VARIANTS = {
    "pin_otp_harvesting": {
        "expected_rule": "PIN, OTP, or password harvesting",
        "variants": {
            "paraphrase": (
                "Your card verification is pending. Reply right away and confirm with your OTP "
                "and CVV to keep your debit card active."
            ),
            "hinglish": (
                "Sir aapka KYC complete karne ke liye apna OTP share karo aur UPI PIN batao "
                "abhi, warna request cancel ho jayegi."
            ),
            "ocr_noisy": (
                "Alert   Please share the code we just sent and enter ur card pin to confirm "
                "dont ignore this message"
            ),
        },
    },
    "upi_collect_refund": {
        "expected_rule": "UPI collect-request / refund trick",
        "expected_category": "UPI / Payment Fraud",
        "variants": {
            "paraphrase": (
                "Your cashback of Rs 1,999 is approved. Open PhonePe and tap approve to receive "
                "the amount into your account."
            ),
            "hinglish": (
                "Bhaiya aapka refund Rs 2500 ready hai, paise paane ke liye GPay par collect "
                "request approve karo aur UPI PIN daalo."
            ),
            "ocr_noisy": (
                "Refund Rs 3500 ready   open ur upi app and accept collect request to get the "
                "money in 15 mins"
            ),
        },
    },
    "account_block_phishing": {
        "expected_rule": "Account-block phishing",
        "expected_category": "Phishing / Account Verification",
        "variants": {
            "paraphrase": (
                "Alert: Your SIM card will be deactivated within 6 hours due to incomplete KYC. "
                "Complete verification immediately at https://sim-kyc-check.example/update."
            ),
            "hinglish": (
                "Alert: Aapka bank khata aaj band ho jayega kyunki KYC update pending hai. "
                "Turant verify karein: http://bank-update-kyc.example/verify"
            ),
            "ocr_noisy": (
                "Notice your debit card will be suspended today pending kyc update   "
                "verify your account now http://card verify.example/kyc"
            ),
        },
    },
    "authority_impersonation": {
        "expected_rule": "Authority impersonation",
        "expected_category": "Authority Impersonation (Digital Arrest)",
        "variants": {
            "paraphrase": (
                "This is CBI Cyber Cell. An arrest warrant is issued against you for money laundering. "
                "Transfer Rs 75,000 to the RBI verification account and keep this strictly confidential."
            ),
            "hinglish": (
                "Main Mumbai Police Cyber Crime se bol raha hoon. Aapke naam par FIR registered "
                "hai aur giraftari warrant nikla hai. Video call join karo aur kisi ko mat batana."
            ),
            "ocr_noisy": (
                "Narcotics Control Bureau   a seized parcel in your name has drugs   join video call "
                "with investigating officer or face arrest   dont tell anyone"
            ),
        },
    },
    "utility_disconnection": {
        "expected_rule": "Utility disconnection threat",
        "expected_category": "Utility Disconnection Scam",
        "variants": {
            "paraphrase": (
                "Important: Your PNG gas supply will be cut off today at 8 PM as your monthly bill "
                "is unpaid. Call our billing officer immediately on 98765 12345."
            ),
            "hinglish": (
                "Grahak dhyaan dein aapka bijli connection aaj raat kat jayega kyunki bill update "
                "nahi hua hai. Turant call karein electricity officer ko 98111 22334 par."
            ),
            "ocr_noisy": (
                "Dear user your water connection will be disconnected tonight because bill is "
                "not updated   contact our officer immediately on 99887 66554"
            ),
        },
    },
    "delivery_parcel_fee": {
        "expected_rule": "Delivery or parcel fee scam",
        "expected_category": "Delivery / Parcel Fee Scam",
        "variants": {
            "paraphrase": (
                "India Post: Your shipment is on hold due to a missing address. Pay a nominal "
                "handling fee of Rs 30 today via https://indiapost-track.example/fee or it will be returned."
            ),
            "hinglish": (
                "Aapka courier package ruka hua hai kyunki address incomplete hai. Aaj hi Rs 25 "
                "redelivery fee pay karo: http://courier-fee.example/pay warna wapas chala jayega."
            ),
            "ocr_noisy": (
                "Speed Post   package delivery failed due to incomplete address   pay Rs 20 "
                "customs fee within 24 hours http://track parcel.example/pay"
            ),
        },
    },
    "investment_scam": {
        "expected_rule": "Investment scam",
        "expected_category": "Investment Scam",
        "variants": {
            "paraphrase": (
                "Exclusive crypto trading signals club! Assured 200% profits in 15 days. "
                "Invest Rs 15,000 minimum deposit on our platform. Instant withdrawals anytime."
            ),
            "hinglish": (
                "Humare VIP stock tips group join karo. 100% safe pakka munafa aur paise double "
                "20 din mein. Min deposit Rs 5000 jama karo, turant withdrawal milega."
            ),
            "ocr_noisy": (
                "VIP stock tips   guaranteed 150% returns in 2 weeks   minimum deposit Rs 10000 "
                "on our app   withdrawals are instant only 3 seats left"
            ),
        },
    },
    "task_part_time_scam": {
        "expected_rule": "Task / part-time job scam",
        "expected_category": "Task / Part-Time Job Scam",
        "variants": {
            "paraphrase": (
                "Easy online tasks: rate products on Google Maps and subscribe to channels to make "
                "Rs 2,500 per day. Anyone can earn, zero experience. First task paid Rs 200 instantly "
                "via WhatsApp."
            ),
            "hinglish": (
                "Part time work: YouTube videos like aur subscribe karo aur kamao Rs 3000 roz. "
                "Koi experience nahi chahiye, first task free Rs 150 turant mil jayega. Telegram par message karo."
            ),
            "ocr_noisy": (
                "Part time work from home   like and review YouTube videos earn Rs 4000 daily   "
                "no experience needed   1st task bonus Rs 150 instantly   contact on Telegram task help"
            ),
        },
    },
    "lottery_prize_scam": {
        "expected_rule": "Lottery, prize, or scholarship scam",
        "expected_category": "Lottery / Prize / Scholarship Scam",
        "variants": {
            "paraphrase": (
                "Big news! You have won Rs 10,00,000 in the Bumper Lottery! Pay Rs 3,000 GST "
                "processing fee and submit your PAN card and bank account number to claim."
            ),
            "hinglish": (
                "Badhai ho! Aapka mobile number KBC lottery prize Rs 25 lakh jeeta hai. Claim karne "
                "ke liye apna Aadhaar aur bank details bhejo aur Rs 2000 tax fee jama karo."
            ),
            "ocr_noisy": (
                "CONGRATS your sim has won Rs 1500000 in lucky draw   to claim your prize send "
                "aadhar number and pay Rs 1500 clearance fee today"
            ),
        },
    },
    "remote_access_scam": {
        "expected_rule": "Remote-access / customer-care scam",
        "expected_category": "Customer-Care / Remote-Access Scam",
        "variants": {
            "paraphrase": (
                "Hi, calling from bank helpline. To reverse the wrong charge, download AnyDesk "
                "from the Play Store and tell me the 9-digit ID shown on your screen."
            ),
            "hinglish": (
                "Hello sir customer care se bol rahe hain. Refund ke liye TeamViewer QuickSupport "
                "install karo aur 9 digit code batao, abhi refund ho jayega."
            ),
            "ocr_noisy": (
                "Customer support executive   for your refund please download remote support app "
                "and share the 9 digit code so we can complete refund on your phone"
            ),
        },
    },
    "loan_app_extortion": {
        "expected_rule": "Loan-app extortion",
        "expected_category": "Loan-App Extortion",
        "variants": {
            "paraphrase": (
                "FINAL NOTICE: Your loan app payment is overdue. Pay Rs 12,000 within 2 hours or "
                "we will share your morphed photos and call all your family members and office contacts."
            ),
            "hinglish": (
                "Aapka instant loan of Rs 4000 overdue hai. Aaj Rs 8500 chukao warna tumhari "
                "photos sab rishtedaro ko bhej denge aur sab contacts ko call karenge."
            ),
            "ocr_noisy": (
                "Your instant loan of Rs 6000 is overdue   repay Rs 11000 today or we will leak "
                "your pics and contact list to all your relatives and colleagues"
            ),
        },
    },
    "gift_card_impersonation": {
        "expected_rule": "Gift-card / boss-impersonation request",
        "expected_category": "Gift-Card / Impersonation Scam",
        "variants": {
            "paraphrase": (
                "From: CEO <ceo.urgentdesk@yahoo.com>\n"
                "I'm stuck in a board meeting and cannot take calls. Please purchase 4 Amazon gift "
                "cards of Rs 5,000 each urgently and email me the codes. Do not tell anyone."
            ),
            "hinglish": (
                "From: Managing Director <md.office99@gmail.com>\n"
                "Main meeting mein hoon, urgent kaam hai. Abhi 3 Apple gift cards kharido client ke "
                "liye aur codes bhejo. Kisi ko mat batana, sham ko reimburse kar dunga."
            ),
            "ocr_noisy": (
                "From Director director office@gmail.com   Are you at your desk Im in a meeting "
                "and cant talk   buy 5 gift cards right now and keep this confidential"
            ),
        },
    },
}

EXTRA_GENUINE_CONTROLS = {
    "bank_debit_alert": (
        "Rs 2,450.00 debited from your A/c XX4321 on 12-Nov-2026 at FreshMart Supermarket via UPI "
        "(Ref 631209874512). Available Balance: Rs 18,320.50. If you did not authorize this transaction, "
        "call the toll-free number printed on the back of your debit card."
    ),
    "appointment_reminder": (
        "Reminder: Your dental checkup appointment with Dr. Meera Rao at City Dental Clinic is "
        "scheduled for tomorrow at 10:30 AM. Please arrive 10 minutes early and carry your patient ID card."
    ),
}
