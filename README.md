# Background

I want to create a secure encryption and decryption solution for safeguarding personal passwords with the following background and requirements.
Please review them and if there is any real issue or contradiction in the requirements, stop processing immediately and clarify them with me by referencing list item numbers. Otherwise, please proceed with implementation.

---

# Requirements

## General

1. The user will memorize a master password, and use this solution to obtain encrypted strings by providing his/her master password, a service name for which the password needs to be encrypted, and the user ID.
2. Use cryptography for encryption and decryption to align with password security and cryptography industry standards. The encryption and decryption algorithm must NOT involve a 3rd party library, and must only use APIs supported by the major web browsers.
3. Every encrypted string has the same fixed length regardless of raw password length. The password is padded to 50 bytes with 0x00 before encryption, and the padding is stripped after decryption. The payload is version (1) + salt (16) + IV (12) + ciphertext (50) + GCM tag (16) = 95 bytes, encoded as Base64URL without padding, giving exactly 127 printable characters.
4. A JSON string will be constructed with the "sn" (service name), "uid" (user ID) and "v" (encrypted password) fields. The JSON string will then be Base64-encoded with btoa(), then percent-encoded with encodeURIComponent() to form a URL fragment. This URL fragment will be appended to the website URL as "#d=..." to form the final URL that can be shared and used for generating a QR code.
5. A small self-written QR encoder (byte mode, error correction level M, version 20, no dependencies, no cryptography) is bundled in the repo.
6. The service name and user ID are printed as labels above the QR code.
7. A website hosted on GitHub page will be created to generate an image (via native Canvas API) that contains the QR code, the web service name and the user ID. The user will provide the user ID, his/her master password, the service name and his/her web service account password to obtain the QR code.
8. The user can scan the QR code with his/her phone's built-in camera app to obtain a URL that, when opened, brings the user to the website with the JSON value filled. He/she will then enter his/her master password to obtain the raw service password. The user can manually send the same URL to another device by any means (messaging, email, typing).
9. If the master password is lost, by design, there is no way to recover the encrypted passwords.
10. By design, the conversion of encrypted string to QR codes doesn't necessarily improve security.
11. The whole solution runs on client side only. No server is involved except GitHub hosting the website.

---

## Cryptography

1. Encryption and decryption must only use the browser's built-in Web Crypto API, with no third-party code.
2. Key derivation: PBKDF2-HMAC-SHA-512, 600,000 iterations, with a random 16-byte salt per encryption.
3. Cipher: AES-256-GCM with a random 12-byte IV, using crypto.getRandomValues.
4. Versioning: a 1-byte version in the payload, so parameters can be upgraded later while old QR codes still decrypt.
5. Encryption and decryption speed is NOT a concern of this solution.
6. The service name, user ID and version are bound to the ciphertext as AES-GCM associated data. Decryption must fail if the labels are altered or mismatched.
    - The associated data follows this format:
        - 1 byte: version
        - 1 byte: service name length
        - Service name bytes
        - 1 byte: user ID length
        - User ID bytes
7. The code is written in crypto.js.
    - The code should be reusable and generic.
    - The cryptography algorithm is fixed and not configurable.
    - It does NOT perform any length checks.
    - It takes length for padding as input.
    - The AAD will constructed in utils.js and will be an input.
    - Methods:
        - encrypt(masterPassword, plaintext, aad, padLength)
        - decrypt(masterPassword, payload, aad)
8. A supported version list is maintained in a constant array at the top of crypto.js.
9. The version number will now be 1 and is a constant at the top of crypto.js.
10. During decryption, it checks whether the version is supported, and will throw an error to allow the page to display an error to the user.

---

## The website

1. Only need to support Chrome.
2. The layout of the website must be responsive and support desktop browser and mobile browser.
    - The main layout area should cover the entire page on mobile but be wide enough to fully display text in all input fields.
3. For input fields that have length requirements, an indicator labeled "X / Y" (where X is the current input length and Y is the max length) should be displayed with green or red color to indicate whether the current input matches length requirements.
4. The website displays a master password input field and 2 tabs.
    - The master password input field is above the 2 tabs, and its value remains when switching between tabs.
    - The Encrypt tab allows user to input "Service / domain name", "User ID" and "Service password". There's an Encrypt Password button to obtain a QR code and URL.
    - The Decrypt tab allows user to paste the JSON value into a textarea. There's a Decrypt Password button to obtain the raw service password in read-only password input field.
    - All password input fields (applicable to both Encrypt and Decrypt tabs) must allow 2 display modes, asterisk display mode (default) and revealed mode, toggled by a Show/Hide button.
5. When the user navigates to the website, the website checks for an optional URL fragment (#d=...). If exists, it automatically switches to the Decrypt tab, applies decodeURIComponent() to the URL fragment, performs atob() to Base64-decode the value into JSON, then populates JSON value into the JSON textfield and removes the URL fragment from the address bar without refreshing the page. The user can then enter his master password and click the Decrypt Password button to obtain the decrypted password that displays in asterisk characters and requires the user to click the Show button to reveal the raw password in the read-only text field.
6. On the Encrypt tab, when the Encrypt Password button is clicked, user input validation will be performed on all input fields. If successful, it will generate a QR code and display the QR code, a "Download image" button, a Copy URL button, and a Verify Master Password input field and a Verify button for consequent verification of the encryption result in case of previous typo of the master password.
    - The "Download image" button will download the image to local disk with a filename in this pattern: <service name>-<user id>.png. Replace illegal filename characters with underscore characters.
    - The displayed QR code can be clicked, and will open up a URL in a new browser tab.
    - A Copy URL button will allow copying the URL to clipboard (via document.execCommand()).
    - The image will add a "For testing only" text if the website isn't running in production environment (GitHub Pages).
    - The URL will only work on the same environment.
        - In production environment (GitHub Pages, host name ending in .github.io), the URL will be the GitHub Pages HTTPs URL (put a placeholder at the top of app.js).
        - In local environment with a web server (localhost URL), the URL will be the current HTTP URL.
        - In local environment without a web server (file:// URL), the URL will be the current file:// URL.
    - User can input his/her master password into the Verify Master Password input field and click the Verify button. It should show a green or red banner about the verification result. Verification will be done by performing a decryption with the 2nd master password against the encrypted password.
7. On the Decrypt tab, when the Decrypt Password button is clicked, user input validation will be performed on the master password and the JSON value.
8. No validation is performed on the decrypted raw service password.
9. The application must NOT initiate any additional network requests after the initial website resources have been loaded. No Fetch API call is in the project code, and by not using any 3rd party library.
10. It will be hosted on GitHub Pages.
11. The project code will run on local without a web server (using file:// URL and localhost URL).
12. The JavaScript must contain methods that can be easily tested.
13. Apply classic-script style to all JS files.
14. The project should consist of index.html, styles.css, app.js, utils.js, crypto.js, qr-writer.js and test.js.
    - index.html must not exceed 100 lines of code.
    - app.js contains UI, user validation and Canvas code.
    - utils.js contains any non-cryptography utility code, such as Base64URL encode and decode, the 127-character output validation (Input validation 5), the AAD builder (using the version constant from crypto.js or reading from the "v" value), JSON building and URL handling.
    - crypto.js contains all cryptography code, such as padding, salt and IV generation, PBKDF2 and AES-GCM.
    - qr-writer.js contains QR code generation code including input length validation for QR version 20.
15. The project code MUST be tidy, concise and easy to read and maintain.
16. For local environment, only need to support localhost as Crypto API may not work with IP addresses.

---

## Input validation

1. Any leading and trailing spaces in the input fields will be automatically trimmed, so input validation happens after trimming the values.
2. The master password and service passwords must be 10 to 50 ASCII characters, specifically letters, digits and symbols. Any other input (spaces, accents, emojis, IME input) is rejected. There won't be complex validation on the value, such as checking for repeating characters.
3. Service names must be 2 to 20 ASCII characters, specifically letters, digits, symbols and spaces. Any other input (accents, emoji, IME input) is rejected.
4. User IDs must be 5 to 40 ASCII characters, specifically letters, digits and symbols. Any other input (spaces, accents, emojis, IME input) is rejected.
5. The encrypted string must be also printable characters without spaces. There must be output validation on the encrypted string.
6. The label above the input fields should have inform user about the min and max lengths with a "(X to Y characters)" text in secondary color.
7. Use maxLength on HTML input elements to limit the number of characters user can input.

---

## Unit testing

1. It should contain 100~200 unit test cases to prove encryption and decryption are working. Functionality other than cryptography doesn't require testing.
2. The unit test must not override any cryptography configurations.
3. To run the test, I will execute crypto.js and utils.js followed by test.js in a web browser developer console. The test.js file should print a console report on the numbers of successful and failed test cases.
