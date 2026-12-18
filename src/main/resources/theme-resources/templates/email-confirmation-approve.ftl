<#import "template.ftl" as layout>
<@layout.registrationLayout displayRequiredFields=false displayMessage=false; section>
  <#if section = "form">
    <p id="mlc-approve-prompt">${msg("magicLinkContinuationApprovePrompt")}</p>
    <form id="kc-magic-approve-form" method="post" action="${magicLinkContinuation.confirmUrl}">
      <input type="hidden" name="key" value="${magicLinkContinuation.key}"/>
      <input class="${properties.kcButtonClass!} ${properties.kcButtonPrimaryClass!} ${properties.kcButtonBlockClass!} ${properties.kcButtonLargeClass!}"
             type="submit" id="kc-approve" value="${msg("magicLinkContinuationApprove")}"/>
    </form>
  </#if>
</@layout.registrationLayout>
