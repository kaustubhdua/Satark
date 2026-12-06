"""Every API route must require authentication unless it is on the explicit public list below."""
import unittest

import satark_backend

PUBLIC = {
    "/api/health", "/api/health/storage",
    "/api/auth/email-verification/request", "/api/auth/email-verification/complete",
    "/api/auth/signup", "/api/auth/login",
    "/api/auth/password-reset/request", "/api/auth/password-reset/complete",
}


def routes():
    for route in satark_backend.router.routes:
        for method in sorted((getattr(route, "methods", None) or set()) - {"HEAD", "OPTIONS"}):
            yield method, route.path, [getattr(d.call, "__name__", "") for d in route.dependant.dependencies]


class AuthorizationMatrixTests(unittest.TestCase):
    def test_public_routes_exist(self):
        actual = {p for _, p, _ in routes()}
        for path in PUBLIC:
            self.assertIn(path, actual, f"{path} is listed as public but is not implemented")

    def test_non_public_routes_require_authentication(self):
        for method, path, deps in routes():
            if path not in PUBLIC:
                self.assertIn("current_user", deps, f"{method} {path} must require authentication")


if __name__ == "__main__":
    unittest.main()
