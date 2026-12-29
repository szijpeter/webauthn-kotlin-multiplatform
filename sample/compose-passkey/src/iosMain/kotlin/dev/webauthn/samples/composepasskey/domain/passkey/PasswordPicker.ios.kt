package dev.webauthn.samples.composepasskey.domain.passkey

import androidx.compose.runtime.Composable
import kotlinx.coroutines.suspendCancellableCoroutine
import platform.AuthenticationServices.ASAuthorization
import platform.AuthenticationServices.ASAuthorizationController
import platform.AuthenticationServices.ASAuthorizationControllerDelegateProtocol
import platform.AuthenticationServices.ASAuthorizationControllerPresentationContextProvidingProtocol
import platform.AuthenticationServices.ASAuthorizationErrorCanceled
import platform.AuthenticationServices.ASAuthorizationErrorDomain
import platform.AuthenticationServices.ASAuthorizationPasswordProvider
import platform.AuthenticationServices.ASPasswordCredential
import platform.Foundation.NSError
import platform.UIKit.UIApplication
import platform.UIKit.UIWindow
import platform.darwin.NSObject
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

@Composable
internal actual fun rememberPasswordPicker(): suspend () -> SavedPassword? = { selectSavedPassword() }

private suspend fun selectSavedPassword(): SavedPassword? {
    val window = checkNotNull(UIApplication.sharedApplication.keyWindow)
    val controller = ASAuthorizationController(listOf(ASAuthorizationPasswordProvider().createRequest()))
    return suspendCancellableCoroutine { continuation ->
        val delegate = object : NSObject(),
            ASAuthorizationControllerDelegateProtocol,
            ASAuthorizationControllerPresentationContextProvidingProtocol {
            override fun presentationAnchorForAuthorizationController(controller: ASAuthorizationController): UIWindow =
                window

            override fun authorizationController(
                controller: ASAuthorizationController,
                didCompleteWithAuthorization: ASAuthorization,
            ) {
                val login = didCompleteWithAuthorization.credential as? ASPasswordCredential
                if (continuation.isActive) continuation.resume(login?.let { SavedPassword(it.user, it.password) })
            }

            override fun authorizationController(
                controller: ASAuthorizationController,
                didCompleteWithError: NSError,
            ) {
                if (!continuation.isActive) return
                if (didCompleteWithError.domain == ASAuthorizationErrorDomain &&
                    didCompleteWithError.code == ASAuthorizationErrorCanceled
                ) {
                    continuation.resume(null)
                } else {
                    continuation.resumeWithException(IllegalStateException("Password selection failed"))
                }
            }
        }
        controller.delegate = delegate
        controller.presentationContextProvider = delegate
        // AuthenticationServices holds weak references. Retain the delegate until completion.
        continuation.invokeOnCancellation {
            if (controller.delegate === delegate) controller.cancel()
        }
        controller.performRequests()
    }
}
