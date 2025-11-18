# Server-side-vulnerabilities_Manu
Task -1
LDAP Injection Cheat Sheet

Overview:
Lightweight Directory Access Protocol (LDAP) allows applications to remotely query and manage directory services, such as user information and organizational data. LDAP Injection occurs when user input isn't properly sanitized and is used to build LDAP queries — allowing attackers to manipulate queries and gain unauthorized access or retrieve sensitive data.

What is LDAP Injection?
LDAP injection exploits vulnerabilities in web applications that dynamically construct LDAP queries based on untrusted input.
Similar to SQL Injection but targets directory services.
Typically impacts applications that use LDAP for authentication or directory lookup.

Common Causes:
•	Lack of input sanitization
•	Improper or unsafe concatenation of user input into LDAP queries
•	Absence of safer or parameterized LDAP interfaces

Impact:
LDAP Injection could allow:
•	Unauthorized access to LDAP content
•	Bypass of authentication and authorization
•	Modification of directory data
•	Escalation of privileges

Vulnerability: LDAP Injection
Found in: https://hackerone.com/reports/359290
Description: While performing a user registration, is it possible to edit the request and inject invalid characters, resulting in a LDAP injection


Steps to reproduce:
1.	Visit page https://Registration/Home/New
2.	Start a new registration process with "regular" data
3.	The request is correctly processes
4.	Start a new registration process and use a double quote as first name
5.	You will get a fatal error

Error 0x80005000 is specific of LDAP, this means that the application is trying to handle user data without sanitizing it
Impact:
Attacker could enumerate current domain or exfiltrate data.
On more practical terms, since user should be manually validated, attacker could bypass such activation. That's a serious threat, because all requests must be approved and verified by other US Officers.
Suggested Mitigation/Remediation Actions:
Application should sanitize all user input before trying to store it in any way.

SQL Injection:
SQL Injection is a web security vulnerability that allows an attacker to interfere with the queries that an application makes to its database. It generally occurs when untrusted data is used without proper validation or escaping, allowing malicious SQL to be executed on the database.
SQL Injection can lead to:
•	Spoofing identity
•	Tampering data
•	Repudiation
•	Disclosure of sensitive information
•	Loss of integrity and availability
•	Gaining admin control of the database
Vulnerability:  SQL injection in URL path leads to Database Access
Found in: https://corporate.admyntec.co.za/ 
Description: The application https://corporate.admyntec.co.za/ application has an SQL injection in the URL paths since it takes the ID numbers in there and insert them directly into the backend SQL query without sanitizing them. In the registration, user ID number (Passport or National ID), Organization number are requested, as well as relevant docs. These are all stored in the backend Database.
https://corporate.admyntec.co.za/customerInsurance/newCustomerStep8/userId/868878/customerId/732562'/contactPersonId/0
Steps to reproduce:
•	Using the URL generated when we get displayed the Insurance.
•	Introduce a single quote next to the customer ID number and you realize this breaks the backend query.
Code120Bytes
https://corporate.admyntec.co.za/customerInsurance/newCustomerStep8/userId/868878/customerId/732562'/contactPersonId/0  
•	Send this URL to any SQL exploitation tool like SQLmap, Add an asterisk to the customer ID number to tell the tool that's the injection point. We can dump the database now.
Recommendation
If you are taking parameters and inserting them into the backend SQL query, sanitize them to do away with any special characters attached to them.
Consider putting the application behind a WAF to make a potential SQLi vulnerability exploitation a bit tedious for an attacker.
Impact:
An attacker can exploit this to dump and download the backend database. This will give them access user information

Vulnerability:
SQL injection in GraphQL endpoint through embedded_submission_form_uuid parameter
Description:
The embedded_submission_form_uuid parameter in the /graphql endpoint was vulnerable to a SQL injection. This allowed an attacker to extract information from the public and secure schema.
Impacted Data:
We have determine that the vulnerability was not exploited. A thorough explanation can be found in the report below.
Root cause:
HackerOne.com has a GraphQL endpoint that the frontend uses to query its backend. When the embedded submission form feature was introduced, a design decisions was made to leverage a GraphQL parameter rather than an input field. Input fields are properly sanitized. However, GraphQL parameters, were not. These GraphQL parameters were not designed to take raw user input. Here's the vulnerable piece of code: 

unless database_parameters_up_to_date
  safe_query = ''
  new_parameters.each do |key, value|
    safe_query += "SET SESSION #{key} TO #{value};" # <-- 😮
  end
  begin
    connection.query(safe_query)
  rescue ActiveRecord::StatementInvalid => e
    # NOTE: when the transaction is aborted, we cannot set or reset any parameters.
    # Changes of previous SET statements are undone as well, so we can safely do
    # nothing here
    raise e unless e.cause.is_a? PG::InFailedSqlTransaction
  end
end
The reason why we have to pass down these parameters to the PostgreSQL query level, is because HackerOne.com's database has two separate schemas. The public schema, which is where all the data resides and what we call the secure schema. The latter is a set of derived views from the public schema that returns data based on the currently signed in user (or signed out, for that matter). By default, GraphQL queries the secure schema. These derived views are automatically generated based on authorization logic we define in our GraphQL layer. This reduces the changes of information disclosure vulnerabilities, such as IDOR and SQL injections. Even when an attacker were to be able to query the secure schema, it'd reduce the number of exposed records significantly.
The embedded_submission_form_uuid parameter in the /graphql endpoint is vulnerable to a SQL injection.
Code:
curl -X POST http://localhost:8080/graphql\?embedded_submission_form_uuid\=1%27%3BSELECT%201%3BSELECT%20pg_sleep\(30\)%3B--%27
Impact
The SQL injections seems to be executing in the context of the secure schema, so impact is currently unknown. However, since an attacker may be able to switch schemas, we should consider this to have a high impact on confidentiality.
Vulnerability: Blind SQL Injection
Description: A blind SQL injection was found on id.indrive.com that allowed an attacker to retrieve information from the database by using conditional responses. Where they found it: A blind SQL injection was found on id.indrive.com
Steps To Reproduce:
•	Go to https://promo.indrive.com/10ridestogetprize_ru/random
•	Click "Сгенерировать". A request to https://id.indrive.com/api/ten-drives/custom-winners/ten_drive_kz_second_weeks/number_trips/29/5/phone will be made:
•	Repeat this request, but change the path to:
/api/ten-drives/custom-winners/ten_drive_kz_second_weeks/number_trips/1/999%20or%201=1—
•	A random entry from the database will be returned:
•	Change the path in a query to:
/api/ten-drives/custom-winners/ten_drive_kz_second_weeks/number_trips/1/999%20or%201=2—
•	The response from the server will be empty:
curl -i -s -k -X $'GET' \
    -H $'Host: id.indrive.com' -H $'User-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:102.0) Gecko/20100101 Firefox/102.0' -H $'Accept: application/json, text/plain, */*' -H $'Accept-Language: en-US,en;q=0.5' -H $'Accept-Encoding: gzip, deflate' -H $'Origin: https://promo.indrive.com' -H $'Referer: https://promo.indrive.com/' -H $'Sec-Fetch-Dest: empty' -H $'Sec-Fetch-Mode: cors' -H $'Sec-Fetch-Site: same-site' -H $'Te: trailers' -H $'Connection: close' \
    $'https://id.indrive.com/api/ten-drives/custom-winners/ten_drive_kz_second_weeks/number_trips/1/999%20or%201=1--'
  curl -i -s -k -X $'GET' \
    -H $'Host: id.indrive.com' -H $'User-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:102.0) Gecko/20100101 Firefox/102.0' -H $'Accept: application/json, text/plain, */*' -H $'Accept-Language: en-US,en;q=0.5' -H $'Accept-Encoding: gzip, deflate' -H $'Origin: https://promo.indrive.com' -H $'Referer: https://promo.indrive.com/' -H $'Sec-Fetch-Dest: empty' -H $'Sec-Fetch-Mode: cors' -H $'Sec-Fetch-Site: same-site' -H $'Te: trailers' -H $'Connection: close' \
    $'https://id.indrive.com/api/ten-drives/custom-winners/ten_drive_kz_second_weeks/number_trips/1/999%20or%201=2--'
Impact:
This vulnerability allows attackers to inject any SQL statements into a query.
For example, I was able to retrieve the SQL version: PostgreSQL 14.8 (Ubuntu 14.8-0ubuntu0.22.04.1)
