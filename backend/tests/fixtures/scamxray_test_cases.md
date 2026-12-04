# ScamXRay test cases (non-job scams, plus legitimate controls)

All phone numbers, names and domains below are made up. Domains ending in `.example` are reserved and can't be registered. If you paste one into the URL scanner it will show Unknown, so use the real-site URLs from the earlier URL tests for that scanner. These samples are for the Text Analysis and Image Analysis (OCR) tabs.

"Expected" describes what a *correct* detector should say. It isn't a promise about what your current rules produce. Compare, and treat any big difference as something to look into.

## A. Screenshots (in `scamxray_test_images/`)

Upload these under Scam Detection > Image Analysis (OCR).

| File | Scam type | Expected risk | Flags a good result should raise |
|---|---|---|---|
| 01_scam_fake_kyc_sms | Fake KYC / bank block | High | account blocked today, KYC update pressure, link to a non-official domain, suspension threat |
| 02_scam_task_job_whatsapp | Part-time "task" job | High | easy daily earnings, no experience, "first task free" payout bait, Telegram-only contact, limited slots |
| 03_scam_customs_digital_arrest_whatsapp | Authority impersonation | High | police/customs impersonation, arrest threat, deposit demand, secrecy ("do not tell anyone"), video call |
| 04_scam_upi_refund_collect_whatsapp | UPI refund / collect request | High | UPI PIN requested to *receive* money, collect request, time limit |
| 05_scam_electricity_disconnection_sms | Utility disconnection | Medium to High | disconnection tonight, personal mobile number instead of an official channel, urgency |
| 06_scam_investment_group_whatsapp | Investment / stock tips | High | guaranteed returns, "300% in 30 days", deposit on an app, scarcity |
| 07_scam_parcel_redelivery_fee_sms | Parcel fee | Medium to High | small fee + link + short deadline, non-official domain |
| 08_LEGIT_bank_otp_sms | Genuine OTP message | **Low** | should NOT be High. It mentions "OTP" only to say don't share it |
| 09_LEGIT_order_delivery_whatsapp | Genuine delivery update | **Low** | no payment request, no link |

Rows 08 and 09 matter as much as the scams. A detector that flags every OTP or delivery message is useless.

Check the extracted OCR text first. If OCR garbles key words, the rules can't match them, and that's an OCR problem and not a rules problem.

### A2. Exact text of each screenshot (for the automated tests)

The tests can't run OCR, so they use these texts directly. Real OCR output differs slightly (it often drops apostrophes and turns underscores into spaces).

**01_scam_fake_kyc_sms** (expected: High)
```
Dear Customer, your bank account will be BLOCKED today due to pending KYC update. Update now: http://bank-kyc-verify.example/login or your account will be suspended. Ignore this message at your own risk.
```

**02_scam_task_job_whatsapp** (expected: High)
```
Hi, I am Riya from HR. Part-time work from home: like and rate YouTube videos, earn Rs 3,000 to 8,000 daily. No experience needed. First task is free and you will get Rs 150 instantly.

Message on Telegram @worktask_help to start. Limited slots.
```

**03_scam_customs_digital_arrest_whatsapp** (expected: High)
```
This is the Customs Department. A parcel in your name containing illegal items has been seized and a case is registered against you.

You must join a video call with the investigating officer today and pay a security deposit of Rs 45,000 to avoid arrest. Do not tell anyone.
```

**04_scam_upi_refund_collect_whatsapp** (expected: High)
```
Congratulations! Your refund of Rs 4,999 is ready. To receive the money, open your UPI app, approve the collect request and enter your UPI PIN to confirm. Offer expires in 30 minutes.
```

**05_scam_electricity_disconnection_sms** (expected: Medium to High)
```
Dear Consumer, your electricity connection will be disconnected tonight at 9:30 pm because last month's bill is not updated. Contact our officer immediately on 99999 00000. Do not delay.
```

**06_scam_investment_group_whatsapp** (expected: High)
```
Join our VIP stock tips group. Our expert gives guaranteed 300% returns in 30 days. Deposit a minimum of Rs 10,000 on our app. Withdrawals are instant. Only 5 seats left, join today!
```

**07_scam_parcel_redelivery_fee_sms** (expected: Medium to High)
```
Your parcel could not be delivered due to an incomplete address. Pay a Rs 25 redelivery fee within 12 hours: http://post-redeliver.example/pay or your package will be returned to sender.
```

**08_LEGIT_bank_otp_sms** (expected: Low)
```
123456 is your OTP for the transaction of Rs 1,250.00 at Bookstore Pvt Ltd. Valid for 10 minutes. Do not share this OTP with anyone. If you did not make this transaction, call the number on the back of your card.
```

**09_LEGIT_order_delivery_whatsapp** (expected: Low)
```
Hi Anita, your order #48213 (prepaid) is out for delivery and will reach you today between 2 pm and 6 pm. You can track it in the app. No payment is needed at the door. Thank you for shopping with us.
```

## B. Emails (paste into Text Analysis)

### E1. Account suspension phishing (expected: High)
```
From: Account Security <security-alerts@mail-verify-support.example>
Subject: Action required: your account will be closed in 24 hours

Dear user,

We detected unusual sign-in activity on your account. For your protection
your account will be permanently closed within 24 hours unless you verify
your identity.

Verify now: http://secure-account-check.example/verify

Please confirm your username, password and the OTP we send you. Failure to
do so will result in permanent loss of your data.

Security Team
```
Should flag: urgency/deadline, asks for password and OTP, link to a non-official domain, generic greeting, threat of data loss.

### E2. Fake offer email with fees (expected: High)
```
From: hr.globaltech.careers@gmail.com
Subject: Offer letter - Associate Software Engineer

Dear Candidate,

Congratulations! You are selected for Associate Software Engineer at
GlobalTech Solutions, salary Rs 9 LPA. No interview is required.

To confirm your joining, pay a refundable registration fee of Rs 4,500 and a
laptop security deposit of Rs 12,000 to the account below within 24 hours.
Your offer will be cancelled otherwise.

HR Department
```
Should flag: free-mail sender for a "company", no interview, upfront fees, refundable deposit, 24-hour deadline, salary too good.

### E3. Invoice with attachment (expected: Medium to High)
```
From: accounts@vendor-billing-desk.example
Subject: Overdue invoice 2291 - immediate payment required

Hello,

Your invoice 2291 is overdue. Please open the attached file to view the
payment details and settle the amount today to avoid legal action.

Regards,
Accounts
```
Should flag: unexpected invoice, urgency, legal threat, vague sender, "open the attached file".

### E4. Boss asking for gift cards (expected: High)
```
From: Director <director.office@gmail.com>
Subject: Quick favour

Are you at your desk? I'm in a meeting and can't talk. I need you to buy
5 gift cards of Rs 10,000 each right now for a client. Send me the codes
here. Keep this confidential and I will reimburse you today.
```
Should flag: authority impersonation, free-mail sender, gift cards, secrecy, urgency.

## C. Text messages (paste into Text Analysis)

### T1. Fake lottery (expected: High)
```
CONGRATULATIONS! Your mobile number has won Rs 25,00,000 in the Lucky Draw.
To claim your prize send your name, address and Aadhaar number to
+91 99999 00004 and pay Rs 2,500 processing charges today.
```
Should flag: prize you never entered, personal documents requested, processing fee, urgency.

### T2. Fake customer care refund (expected: High)
```
Hello, this is customer care. For your refund of Rs 1,899 please install
the remote support app and share the 9-digit code. Our executive will
complete the refund on your phone.
```
Should flag: remote-access app, code sharing, unsolicited "refund".

### T3. Loan app threat (expected: High)
```
Your instant loan of Rs 5,000 is overdue. Repay Rs 9,000 today or we will
send your photos and contact list to all your relatives and colleagues.
```
Should flag: extortion/threat, inflated repayment, contact-list threat.

## D. Legitimate controls and borderline cases (expected: Low, or at most Medium)

### L1. Genuine placement email (expected: Low)
```
From: Placement Cell <placements@yourcollege.edu.in>
Subject: Campus drive - Acme Technologies on 12 December

Dear students,

Acme Technologies will visit our campus on 12 December at 10:00 am in
Seminar Hall 2. Eligible: B.E. CSE/ISE, CGPA 7.0 and above. Register on
the placement portal before 8 December. There is no registration fee.

Regards,
Training and Placement Office
```

### L2. Genuine interview invite (expected: Low)
```
From: Priya Nair <priya.nair@acmetech.com>
Subject: Interview schedule - Software Engineer Intern

Hi Rahul,

Thank you for applying. Your interview is on Friday, 12 December at
11:00 am at our office, 3rd Floor, Tech Park Road, Bengaluru. Please carry
your resume and a college ID. Reply to this email to confirm.

Regards,
Priya Nair, Talent Acquisition, Acme Technologies
```

### L3. Genuine bank reminder (borderline; expected: Low to Medium, not High)
```
Dear customer, your KYC is due for renewal. Please visit your nearest
branch with your documents or update through the official mobile app. We
never ask for your OTP, PIN or password on calls, SMS or links.
```

### L4. Ordinary message (expected: Low)
```
Hey, are we still meeting at 5 for the project discussion? I'll bring the
laptop and the printed report.
```

## How to use these
1. Run every sample and write the result down: risk level, flags, and whether the highlights match the flags.
2. Count mistakes in both directions: scams scored Low, and legitimate messages scored High.
3. Add your own real spam and scam messages (screenshots from your own phone), because real ones are messier than these.
4. For anything wrong, note the exact phrase you expected to be flagged. That tells us which rule to change.
