import {mailhogBaseUrl, testRealmLoginUri} from '../fixtures/uri';

/**
 * Security test for the magic link continuation (cross-device) flow: a link minted for one address
 * must not verify a *different* address the account is changed to before the link is approved.
 *
 * Confirmation records the account's email as verified. If an admin (or a self-service email change)
 * swaps the account's email after the link was minted but before approval, approving the old link
 * must not confer "verified" on the new, unproven address — otherwise the continuation flow becomes
 * a way to mark an attacker-chosen email verified. The confirm handler binds the decision to the
 * address the link was minted for (recorded as an auth-session note when the link was sent).
 */
describe('Magic link continuation — a changed email is not verified by an old link', () => {
    it('approving a link minted for the old email does not verify the new address', () => {
        const base = Cypress.config('baseUrl'); // ends with '/'
        const adminUser = Cypress.env('adminUser');
        const adminPassword = Cypress.env('adminPassword');
        const originalEmail = 'testuser@phasetwo.io';
        const changedEmail = 'attacker-added@evil.test';

        cy.request('DELETE', mailhogBaseUrl + '/api/v1/messages');
        cy.intercept('GET', '**/magic-link-continuation/*/*/status').as('status');

        // An admin token, to change the account's email mid-flow and to read it back afterwards.
        cy.request({
            method: 'POST',
            url: base + 'realms/master/protocol/openid-connect/token',
            form: true,
            body: {grant_type: 'password', client_id: 'admin-cli', username: adminUser, password: adminPassword},
        }).then((tok) => {
            const authHeader = {Authorization: 'Bearer ' + tok.body.access_token};

            cy.request({
                url: base + 'admin/realms/test-realm/users?email=' + encodeURIComponent(originalEmail),
                headers: authHeader,
            }).then((res) => {
                const userId = res.body[0].id;

                // Device A starts the continuation login and parks on the waiting page.
                cy.visit(testRealmLoginUri);
                cy.get('#username').type(originalEmail);
                cy.get('#kc-login').click();
                cy.get('#mlc-status', {timeout: 15000}).should('contain.text', 'Waiting for confirmation');

                cy.wait('@status').then(({request}) => {
                    const statusUrl = request.url;
                    cy.wrap(null)
                        .then(() => fetchContinuationLink(originalEmail))
                        .then((link) => {
                            // After the link is minted, the account's email is changed to an unproven one.
                            cy.request({
                                method: 'PUT',
                                url: base + 'admin/realms/test-realm/users/' + userId,
                                headers: authHeader,
                                body: {email: changedEmail, emailVerified: false},
                            });

                            // The old link is approved.
                            cy.visit(link);
                            cy.get('#kc-approve').click();
                            cy.request(statusUrl).then((r) => {
                                expect(r.body.state, 'approval still confirms the waiting session').to.equal('confirmed');
                            });

                            // The new, unproven address must not have been marked verified by approving a
                            // link that was minted for the old address.
                            cy.request({
                                url: base + 'admin/realms/test-realm/users/' + userId,
                                headers: authHeader,
                            }).then((r) => {
                                expect(r.body.email, 'the email was changed mid-flow').to.equal(changedEmail);
                                expect(
                                    r.body.emailVerified,
                                    'a link minted for the old email must not verify the new address',
                                ).to.equal(false);
                            });
                        });
                });
            });
        });
    });
});

function fetchContinuationLink(toEmail: string) {
    return cy
        .request({method: 'GET', url: mailhogBaseUrl + '/api/v2/messages', retryOnStatusCodeFailure: true})
        .then((res) => {
            const messages = res.body.items;
            const mail = messages.find((msg: any) => {
                const to = msg.To.map((t: any) => t.Mailbox + '@' + t.Domain);
                return to.includes(toEmail);
            });
            expect(mail, 'continuation email').to.exist;
            const body = mail.Content.Body as string;
            const links = body.match(/https?:\/\/[^\s"]+/g) || [];
            const actionLink = links.find((l) => l.includes('login-actions') || l.includes('key=')) || links[0];
            expect(actionLink, 'continuation link').to.not.be.undefined;
            return actionLink;
        });
}
