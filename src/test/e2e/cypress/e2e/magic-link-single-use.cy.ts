import {mailhogBaseUrl, testRealmLoginUri} from '../fixtures/uri';
import {user1} from '../fixtures/users';

/**
 * Regression guard for the passwordless browser login use case: a single-use magic link
 * (ext-magic-allow-token-reuse=false) must not be replayable after a completed login. This is the
 * mitigation for the reusable-by-default finding (MagicLinkReusableByDefaultProbeTest): once reuse
 * is turned off, a leaked or forwarded link is spent by the first login and cannot be replayed from
 * another browser. This should PASS today.
 */
describe('Magic link single use (reuse disabled)', () => {
    it('a single-use magic link cannot be replayed after a completed login', () => {
        cy.request('DELETE', mailhogBaseUrl + '/api/v1/messages');

        cy.visit(testRealmLoginUri);
        cy.get('#username').type(user1.username);
        cy.get('#kc-login').click();
        cy.contains('Check your email, and click on the link to log in!');

        cy.wrap(null)
            .then(() => fetchLoginEmail(user1.username))
            .then((mail) => {
                const link = extractLoginLink(mail.Content.Body);

                // First use completes the login.
                cy.visit(link);
                cy.contains('Personal');

                // Replay from a clean browser (no SSO cookie): the spent link must not log in again.
                cy.clearCookies();
                cy.visit(link, {failOnStatusCode: false});
                cy.contains('Personal').should('not.exist');
            });
    });
});

function fetchLoginEmail(toEmail) {
    return cy
        .request({method: 'GET', url: mailhogBaseUrl + '/api/v2/messages', retryOnStatusCodeFailure: true})
        .then((res) => {
            const mail = res.body.items.find((msg) => {
                const to = msg.To.map((t) => t.Mailbox + '@' + t.Domain);
                const subject = msg.Content.Headers.Subject?.[0] || '';
                return to.includes(toEmail) && subject.includes('Log in to Test Realm Display Name');
            });
            expect(mail, 'login email').to.exist;
            return mail;
        });
}

function extractLoginLink(body) {
    const links = body.match(/https?:\/\/[^\s"]+/g);
    expect(links, 'login links').to.not.be.empty;
    return links[0];
}
