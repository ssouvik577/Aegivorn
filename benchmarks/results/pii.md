# Personal data in synthetic documents

2026-12-15 · 5000 documents · dataset sha256 `ee10ffa5207b` · patterns only, default policy

## Kinds that a detector looks for

| Kind | Marked | Found completely | 95% interval |
|---|---|---|---|
| email | 1048 | 100.0% | 100% to 100% |
| ipv6 | 66 | 100.0% | 94% to 100% |
| ipv4 | 890 | 99.9% | 99% to 100% |
| credit card, valid check digit | 437 | 97.0% | 95% to 98% |
| US social security number | 1014 | 96.3% | 95% to 97% |
| phone_number | 904 | 90.8% | 89% to 93% |
| date_of_birth | 2329 | 72.1% | 70% to 74% |
| api_key | 60 | 43.3% | 32% to 56% |
| password | 59 | 35.6% | 25% to 48% |
| street_address | 869 | 4.3% | 3% to 6% |
| address | 562 | 2.5% | 1% to 4% |
| account_number | 141 | 0.0% | 0% to 3% |

## Kinds without a detector

They stay visible. Where the share is above zero, another detector happened to match.

| Kind | Marked | Found completely | 95% interval |
|---|---|---|---|
| bank_routing_number | 256 | 73.0% | 67% to 78% |
| national_id | 46 | 39.1% | 26% to 54% |
| first_name | 1171 | 13.6% | 12% to 16% |
| last_name | 1056 | 6.7% | 5% to 8% |
| tax_id | 23 | 4.3% | 1% to 21% |
| name | 974 | 3.6% | 3% to 5% |
| postcode | 104 | 1.9% | 1% to 7% |
| device_identifier | 247 | 1.6% | 1% to 4% |
| country | 71 | 1.4% | 0% to 8% |
| date | 1157 | 1.3% | 1% to 2% |
| city | 128 | 0.8% | 0% to 4% |
| ssn of another country | 646 | 0.6% | 0% to 2% |
| credit card, invalid check digit | 224 | 0.4% | 0% to 2% |
| user_name | 336 | 0.3% | 0% to 2% |
| employee_id | 1005 | 0.1% | 0% to 1% |
| medical_record_number | 2656 | 0.1% | 0% to 0% |
| license_plate | 579 | 0.0% | 0% to 1% |
| date_time | 204 | 0.0% | 0% to 2% |
| biometric_identifier | 137 | 0.0% | 0% to 3% |
| customer_id | 1031 | 0.0% | 0% to 0% |
| vehicle_identifier | 98 | 0.0% | 0% to 4% |
| time | 106 | 0.0% | 0% to 4% |
| certificate_license_number | 124 | 0.0% | 0% to 3% |
| swift_bic | 28 | 0.0% | 0% to 12% |
| coordinate | 85 | 0.0% | 0% to 4% |
| company_name | 185 | 0.0% | 0% to 2% |
| state | 27 | 0.0% | 0% to 12% |
| health_plan_beneficiary_number | 41 | 0.0% | 0% to 9% |
| unique_identifier | 187 | 0.0% | 0% to 2% |
| url | 23 | 0.0% | 0% to 14% |

## Findings

6605 of 6758 findings (97.7%) touch a marked value. The others are wrong, or right but not marked:

| Finding | Touches a mark | Touches none |
|---|---|---|
| DATE_OF_BIRTH | 1694 | 14 |
| EMAIL_ADDRESS | 1048 | 21 |
| US_SOCIAL_SECURITY_NUMBER | 995 | 2 |
| IP_ADDRESS | 955 | 27 |
| PHONE_NUMBER | 823 | 13 |
| CREDIT_CARD | 424 | 0 |
| PERSON | 238 | 40 |
| PHYSICAL_ADDRESS | 188 | 28 |
| BANK_ACCOUNT_NUMBER | 188 | 3 |
| PASSWORD_ASSIGNMENT | 32 | 3 |
| SLACK_TOKEN | 4 | 0 |
| AWS_ACCESS_KEY_ID | 4 | 0 |
| SERVICE_TOKEN | 4 | 0 |
| AADHAAR_NUMBER | 2 | 0 |
| GITHUB_TOKEN | 2 | 0 |
| STRIPE_KEY | 2 | 0 |
| PRIVATE_KEY | 2 | 0 |
| JWT | 0 | 1 |
| PASSPORT_NUMBER | 0 | 1 |
