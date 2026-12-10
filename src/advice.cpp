#include "detector.h"

Advice getAdvice(const Alert& alert) {
    if (alert.type == "Brute Force") {
        return {
            "Many failed logins targeted one account in a short time.",
            "Someone may be guessing the account password.",
            {
                "Check whether a success followed from the same address.",
                "Confirm the activity with the account owner.",
                "Enable two-step or key-based login.",
                "After review, limit or temporarily block the source address.",
                "Review recent account activity."
            }
        };
    }

    if (alert.type == "Password Spraying") {
        return {
            "One address failed to authenticate to many accounts.",
            "The attacker may be trying common passwords across accounts to avoid lockouts.",
            {
                "Check whether the activity succeeded on any account.",
                "Review the password rules.",
                "After review, block the source address if appropriate.",
                "Check other services that use the same accounts."
            }
        };
    }

    if (alert.type == "Success After Failures") {
        return {
            "A successful login followed repeated failures on the same account.",
            "Treat this as a possible account compromise until verified.",
            {
                "Contact the account owner.",
                "Reset the password.",
                "End active sessions.",
                "Review recent account changes."
            }
        };
    }

    return {
        "An address associated with suspicious failures later signed in to an account it had previously targeted.",
        "The account may have been compromised; investigate promptly.",
        {
            "Contact the account owner.",
            "Reset the password.",
            "End active sessions.",
            "Review recent account changes."
        }
    };
}
