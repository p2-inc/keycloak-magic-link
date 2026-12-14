import { mailhogBaseUrl, emailOtpBruteForceRealmLoginUri } from "../fixtures/uri";
import { user1 } from "../fixtures/users";

// The realm's browser flow uses `reset-credentials-choose-user`, which forwards
// every input to the Email OTP step, so the step itself must not reveal whether
// an account exists. An attacker who can't read the mailbox can only submit
// wrong codes and read the responses: those responses have to be the same for
// an address with an account and for one without.
//
// Brute force protection is turned off for this run (see the Java test), so the
// realm's failureFactor doesn't lock the account before the authenticator's own
// "tries per code" limit (default 5) is reached.
const UNKNOWN_USER = 'nonexistent@phasetwo.io';
const WRONG_TRIES = 5; // the default max-attempts-per-code

describe('Email OTP does not reveal whether an account exists', () => {
    it('Wrong codes get the same responses for an existing and a non-existent address', () => {
        cy.request('DELETE', mailhogBaseUrl + '/api/v1/messages');

        const existing: string[] = [];
        const unknown: string[] = [];

        // Existing account: read the real code only so the wrong ones can't collide with it.
        startSignIn(user1.username);
        cy.wrap(null)
            .then(() => fetchOtpCode(user1.username))
            .then((code) => submitWrongCodes(wrongCodes(code), existing));

        // Same steps, as a fresh browser, for an address with no account.
        cy.clearCookies();
        startSignIn(UNKNOWN_USER);
        cy.wrap(null).then(() => submitWrongCodes(wrongCodes(null), unknown));

        cy.wrap(null).then(() => {
            cy.log(`existing: ${JSON.stringify(existing)}`);
            cy.log(`unknown: ${JSON.stringify(unknown)}`);
            expect(existing).to.have.length(WRONG_TRIES);
            expect(
                unknown,
                'responses to wrong codes for an unknown address must match those for an existing account'
            ).to.deep.equal(existing);
        });
    });
});

function startSignIn(username: string) {
    cy.visit(emailOtpBruteForceRealmLoginUri);
    cy.get('#username').type(username);
    cy.get('#kc-reset-password-form [type="submit"]').click();
    cy.contains('Enter access code');
    cy.contains(username);
}

// Submits each code and records what the page says in response: the error text,
// and whether the code form is still offered.
function submitWrongCodes(codes: string[], responses: string[]) {
    codes.forEach((wrong) => {
        cy.get('#otp').clear().type(wrong);
        cy.get('#kc-submit').click();
        cy.get('.kc-feedback-text')
            .invoke('text')
            .then((text) => {
                cy.get('body').then(($body) => {
                    const formShown = $body.find('#kc-otp-login-form').length > 0;
                    responses.push(`${text.trim()} | form=${formShown}`);
                });
            });
    });
}

function wrongCodes(realCode: string | null): string[] {
    return ['000000', '111111', '222222', '333333', '444444']
        .slice(0, WRONG_TRIES)
        .map((c) => (c === realCode ? '999999' : c));
}

function fetchOtpCode(toEmail: string) {
    return cy
        .request({
            method: 'GET',
            url: mailhogBaseUrl + '/api/v2/messages',
            retryOnStatusCodeFailure: true,
        })
        .then((res) => {
            const mail = res.body.items.find((msg) => {
                const to = msg.To.map((t) => t.Mailbox + '@' + t.Domain);
                const subject = msg.Content.Headers.Subject?.[0] || '';
                return to.includes(toEmail) && subject.includes('Your access code for');
            });
            expect(mail, 'otp email').to.exist;

            const match = mail.Content.Body.match(/Code:\s*(\d{6})/);
            expect(match, 'otp code').to.not.be.null;
            return match[1] as string;
        });
}
