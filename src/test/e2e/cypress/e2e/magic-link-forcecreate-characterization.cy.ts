import {mailhogBaseUrl, testRealmLoginUri} from '../fixtures/uri';

/**
 * Characterization for the passwordless browser login use case: when the magic link authenticator
 * has "create nonexistent user" (ext-magic-create-nonexistent-user) turned on, entering a brand-new
 * email auto-creates the account and sends a link EVEN WHEN the realm has registrationAllowed=false.
 *
 * <p>This PASSES today and pins the current contract: forceCreate overrides the realm's registration
 * switch. It is flagged for security review (self-service account creation on a realm that has
 * registration disabled is surprising), but is asserted here as current behaviour, not as a bug. If
 * the extension is ever changed to respect registrationAllowed, this test flips and must be updated.
 */
describe('Magic link forceCreate characterization (registration disabled)', () => {
    it('forceCreate auto-creates and emails a brand-new user despite registrationAllowed=false', () => {
        cy.request('DELETE', mailhogBaseUrl + '/api/v1/messages');

        cy.visit(testRealmLoginUri);
        cy.get('#username').type('brand-new-user@phasetwo.io');
        cy.get('#kc-login').click();
        cy.contains('Check your email, and click on the link to log in!');

        // Current behaviour: a link is sent, i.e. the account was auto-created.
        cy.wait(5000);
        cy.request(mailhogBaseUrl + '/api/v2/messages').then((response) => {
            expect(response.body.total, 'a magic link is sent to the brand-new address').to.equal(1);
        });
    });
});
