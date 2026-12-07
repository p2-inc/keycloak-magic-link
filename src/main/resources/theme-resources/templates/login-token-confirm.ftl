<#import "template.ftl" as layout>
<@layout.registrationLayout; section>
    <#if section = "title">
        ${msg("doLogIn")}
    <#elseif section = "form">
      <form id="kc-login-token-confirm-form" class="${properties.kcFormClass!}" action="${url.loginAction}" method="post">
        <div class="${properties.kcFormGroupClass!}">
          <p>${kcSanitize(msg("loginTokenConfirmInfo", targetUsername))?no_esc}</p>
        </div>

        <div class="${properties.kcFormGroupClass!}">
          <div id="kc-form-buttons" style="display:flex; gap:1rem;">
            <button class="${properties.kcButtonClass!} pf-m-secondary ${properties.kcButtonLargeClass!}"
                    name="action" id="kc-cancel" type="submit" value="cancel" style="flex:1;">
              ${msg("doCancel")}
            </button>
            <button class="${properties.kcButtonClass!} ${properties.kcButtonPrimaryClass!} ${properties.kcButtonLargeClass!}"
                    name="action" id="kc-continue" type="submit" value="continue" style="flex:1;">
              ${msg("doContinue")}
            </button>
          </div>
        </div>
      </form>
    </#if>
</@layout.registrationLayout>
