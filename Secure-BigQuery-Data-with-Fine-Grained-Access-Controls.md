# Secure BigQuery Data with Fine-Grained Access Controls

Four checkpoints: Task 2, Task 3, Task 4 and Task 5. Task 1 is not scored.

Everything runs in Cloud Shell, including the steps the lab does with clicks in the Console. Nothing to type or edit: Setup reads your project and region by itself.

## Known lab traps/bugs (read first)

1. This lab has no GSP number. Search for it by its full name.
2. The lab does Task 3 and the masking rule in Task 5 with Console clicks. The blocks here create the same things from Cloud Shell. If the masking block prints an error, use the Console steps written out under it (Plan B).
3. Task 5 switches Cloud Shell to act as a service account. If that is left on, every later command runs as the wrong identity. The verify block switches it off at the end; if you stop halfway, run the last section of this file.
4. New access rules take about a minute to apply. If the analyst query in Task 5 says "Access Denied", wait 60 seconds and paste the verify block again.
5. After Task 3 your own student account can no longer read client_name, email or account_number. After Task 4 it sees zero rows. Both are expected: that is the security working.
6. If Cloud Shell shows an Authorize window, click Authorize.
7. The checker lags. If a check fails, wait 30-60 seconds and click again.
8. Check the countdown timer on the lab page for your real time limit; do not trust the advertised duration.

## Setup (Cloud Shell)

Open Cloud Shell and paste:

```bash
cd ~
gcloud config get-value project 2>/dev/null > ~/project
curl -s -H "Authorization: Bearer `gcloud auth print-access-token`" "https://bigquery.googleapis.com/bigquery/v2/projects/`cat ~/project`/datasets/cymbal_wealth_data" | jq -r '.location // empty' | tr 'A-Z' 'a-z' > ~/region
cat ~/project ~/region
```

You should see your project ID, then your region. Both match the Lab setup and access panel on the left of the lab page (Project ID and Region). If the second line is empty, wait a minute and paste again.

## Task 1. Look at the table before it is protected (Cloud Shell, not scored)

```bash
bq show --schema --format=prettyjson cymbal_wealth_data.client_portfolios | jq -r '.[] | "\(.name)  \(.type)"'
bq head -n 5 cymbal_wealth_data.client_portfolios
```

You should see the column names, then the raw rows: real names, emails and full account numbers, from every region. This is the "before" picture.

## Task 2. Create the taxonomy and the two policy tags (Cloud Shell)

```bash
cd ~
printf '{"displayName":"Client Data Sensitivity %s","description":"Taxonomy for classifying sensitive customer portfolio data.","activatedPolicyTypes":["FINE_GRAINED_ACCESS_CONTROL"]}' `cat ~/project` > tax.json
curl -s -X POST -H "Authorization: Bearer `gcloud auth print-access-token`" -H "Content-Type: application/json" "https://datacatalog.googleapis.com/v1/projects/`cat ~/project`/locations/`cat ~/region`/taxonomies" -d @tax.json | jq -r '.displayName // .error.message'
curl -s -H "Authorization: Bearer `gcloud auth print-access-token`" "https://datacatalog.googleapis.com/v1/projects/`cat ~/project`/locations/`cat ~/region`/taxonomies" | jq -r '.taxonomies[0].name // empty' > ~/taxonomy
curl -s -X POST -H "Authorization: Bearer `gcloud auth print-access-token`" -H "Content-Type: application/json" "https://datacatalog.googleapis.com/v1/`cat ~/taxonomy`/policyTags" -d '{"displayName": "PII", "description": "Personally Identifiable Information such as client names and emails"}' | jq -r '.displayName // .error.message'
curl -s -X POST -H "Authorization: Bearer `gcloud auth print-access-token`" -H "Content-Type: application/json" "https://datacatalog.googleapis.com/v1/`cat ~/taxonomy`/policyTags" -d '{"displayName": "Confidential", "description": "High-risk financial attributes such as account numbers"}' | jq -r '.displayName // .error.message'
curl -s -H "Authorization: Bearer `gcloud auth print-access-token`" "https://datacatalog.googleapis.com/v1/`cat ~/taxonomy`/policyTags" > tags.json
jq -r '.policyTags[] | select(.displayName=="PII") | .name' tags.json > ~/piitag
jq -r '.policyTags[] | select(.displayName=="Confidential") | .name' tags.json > ~/conftag
wc -l ~/taxonomy ~/piitag ~/conftag
```

You should see three names printed (Client Data Sensitivity with your project ID, PII, Confidential), then a count of 1 for each of the three files. If you paste the block twice, the first three lines say "already exists" instead; that is fine as long as the three counts are 1.

Check my progress: Create Data Catalog Taxonomy and Policy Tags

## Task 3. Attach the policy tags to the columns (Cloud Shell)

The lab does this with Edit Schema in the Console. This block does the same thing: PII on client_name and email, Confidential on account_number.

```bash
cd ~
curl -s -H "Authorization: Bearer `gcloud auth print-access-token`" "https://bigquery.googleapis.com/bigquery/v2/projects/`cat ~/project`/datasets/cymbal_wealth_data/tables/client_portfolios" > table.json
jq '{schema:{fields:(.schema.fields|map(if (.name=="client_name" or .name=="email") then .+{policyTags:{names:["PII_X"]}} elif .name=="account_number" then .+{policyTags:{names:["CONF_X"]}} else . end))}}' table.json | sed "s|PII_X|`cat ~/piitag`|g;s|CONF_X|`cat ~/conftag`|g" > patch.json
curl -s -X PATCH -H "Authorization: Bearer `gcloud auth print-access-token`" -H "Content-Type: application/json" "https://bigquery.googleapis.com/bigquery/v2/projects/`cat ~/project`/datasets/cymbal_wealth_data/tables/client_portfolios" -d @patch.json | jq -r '.schema.fields[]? | "\(.name)  \(.policyTags.names[0] // "-")"'
```

You should see every column of the table. client_name and email show a long name ending in the same policy tag number, account_number shows a different one, and the other columns show a dash. If nothing is printed, wait 30 seconds and paste again.

Check my progress: Attach Policy Tags to BigQuery Columns for Column-Level Security

## Task 4. Row-level security (Cloud Shell)

The lab runs this SQL in BigQuery Studio. Here it runs from Cloud Shell.

```bash
cd ~
cat > rls.sql <<'EOF'
CREATE OR REPLACE ROW ACCESS POLICY us_region_filter
ON cymbal_wealth_data.client_portfolios
GRANT TO ("serviceAccount:analyst-sa@PROJECT_X.iam.gserviceaccount.com",
          "serviceAccount:admin-sa@PROJECT_X.iam.gserviceaccount.com")
FILTER USING (region = 'US');
EOF
sed "s|PROJECT_X|`cat ~/project`|g" rls.sql | bq query --use_legacy_sql=false
bq query --use_legacy_sql=false "SELECT client_id, advisor_id, region, portfolio_value FROM cymbal_wealth_data.client_portfolios"
```

You should see that the row access policy us_region_filter was created, then an empty result for the second query. Empty is correct: the policy gives rows only to the two service accounts, not to you (trap 5).

Check my progress: Implement Row-Level Security Policies in BigQuery

## Task 5, part 1. The masking rule (Cloud Shell)

The lab does this in the Console (Manage Data Policies). This block creates the same rule: name mask_account_number, Last Four Characters, on the Confidential tag, for the analyst service account.

```bash
cd ~
printf '{"dataPolicyId":"mask_account_number","policyTag":"%s","dataPolicyType":"DATA_MASKING_POLICY","dataMaskingPolicy":{"predefinedExpression":"LAST_FOUR_CHARACTERS"}}' `cat ~/conftag` > dp.json
curl -s -X POST -H "Authorization: Bearer `gcloud auth print-access-token`" -H "Content-Type: application/json" "https://bigquerydatapolicy.googleapis.com/v1/projects/`cat ~/project`/locations/`cat ~/region`/dataPolicies" -d @dp.json | jq -r '.dataPolicyId // .error.message'
printf '{"policy":{"bindings":[{"role":"roles/bigquerydatapolicy.maskedReader","members":["serviceAccount:analyst-sa@%s.iam.gserviceaccount.com"]}]}}' `cat ~/project` > dpiam.json
curl -s -X POST -H "Authorization: Bearer `gcloud auth print-access-token`" -H "Content-Type: application/json" "https://bigquerydatapolicy.googleapis.com/v1/projects/`cat ~/project`/locations/`cat ~/region`/dataPolicies/mask_account_number:setIamPolicy" -d @dpiam.json | jq -r '.bindings[0].members[0] // .error.message'
```

You should see mask_account_number, then the analyst service account. If you see those two lines, skip Plan B.

Plan B, only if that block printed an error (Console):

1. Navigation menu > BigQuery > Security center > Policy tags tab.
2. Click the Client Data Sensitivity taxonomy.
3. Tick the box next to Confidential, then click Manage Data Policies.
4. Click + Add Rule.
5. Data Policy Name 1: mask_account_number
6. Masking Rule 1: Last Four Characters
7. Principals 1: the analyst address printed by this line in Cloud Shell:

```bash
echo "analyst-sa@`cat ~/project`.iam.gserviceaccount.com"
```

8. Click Submit.

## Task 5, part 2. Give the two service accounts their access (Cloud Shell)

```bash
gcloud data-catalog taxonomies policy-tags add-iam-policy-binding `cat ~/piitag` --location=`cat ~/region` --member="serviceAccount:analyst-sa@`cat ~/project`.iam.gserviceaccount.com" --role="roles/datacatalog.categoryFineGrainedReader" --format="value(bindings[0].members)"
gcloud data-catalog taxonomies policy-tags add-iam-policy-binding `cat ~/piitag` --location=`cat ~/region` --member="serviceAccount:admin-sa@`cat ~/project`.iam.gserviceaccount.com" --role="roles/datacatalog.categoryFineGrainedReader" --format="value(bindings[0].members)"
gcloud data-catalog taxonomies policy-tags add-iam-policy-binding `cat ~/conftag` --location=`cat ~/region` --member="serviceAccount:admin-sa@`cat ~/project`.iam.gserviceaccount.com" --role="roles/datacatalog.categoryFineGrainedReader" --format="value(bindings[0].members)"
```

You should see three lines naming the service accounts. The analyst can read names (PII) but not the Confidential tag, so it gets the masked value. The admin can read both.

## Task 5, part 3. Prove it: analyst sees masked, admin sees everything (Cloud Shell)

```bash
echo "waiting 45 seconds for the new access rules" ; sleep 45
gcloud config set auth/impersonate_service_account analyst-sa@`cat ~/project`.iam.gserviceaccount.com
bq query --use_legacy_sql=false "SELECT client_id, client_name, region, account_number FROM cymbal_wealth_data.client_portfolios"
gcloud config set auth/impersonate_service_account admin-sa@`cat ~/project`.iam.gserviceaccount.com
bq query --use_legacy_sql=false "SELECT client_id, client_name, region, account_number FROM cymbal_wealth_data.client_portfolios"
gcloud config unset auth/impersonate_service_account
gcloud config list --format="value(core.account)"
```

You should see two tables with only US rows. In the first (analyst) the account numbers look like XXXXXX7890. In the second (admin) they are complete, like ACCT1234567890. The last line is your student account, which means the service account switch is off again. If the first query says Access Denied, see trap 4.

Check my progress: Configure Dynamic Data Masking on Sensitive Columns

## If commands start failing with permission errors (Cloud Shell)

Cloud Shell is probably still acting as a service account (trap 3). Switch it off:

```bash
gcloud config unset auth/impersonate_service_account
gcloud config list --format="value(core.account)"
```

You should see your student account.
