import unittest
import requests
import time
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

BASE_URL = "https://regions-test.2gis.com/v1"
HEADERS = {"Content-Type": "application/x-www-form-urlencoded"}


def get_token():
    r = requests.post(f"{BASE_URL}/auth/tokens", verify=False, timeout=20)
    cookie = r.headers.get("set-cookie")
    if not cookie or "token=" not in cookie:
        raise ValueError("Не удалось получить токен")
    token = cookie.split("token=")[1].split(";")[0]
    return {"Cookie": f"token={token}"}


class TestFavoritesAPI(unittest.TestCase):

    def setUp(self):
        self.auth = get_token()

    # Позитивные
    def test_TC1_valid_creation(self):
        """TC1"""
        data = {"title": "Park", "lat": 55.028254, "lon": 82.918501, "color": "BLUE"}
        r = requests.post(f"{BASE_URL}/favorites", headers={**HEADERS, **self.auth},
                          data=data, verify=False, timeout=5)
        self.assertEqual(r.status_code, 200)
        json = r.json()
        for field in ["id", "title", "lat", "lon", "created_at"]:
            self.assertIn(field, json)

    def test_TC5_min_title_length(self):
        """TC5"""
        data = {"title": "A", "lat": 55.028254, "lon": 82.918501}
        r = requests.post(f"{BASE_URL}/favorites", headers={**HEADERS, **self.auth},
                          data=data, verify=False, timeout=5)
        self.assertEqual(r.status_code, 200)

    def test_TC9_color_optional(self):
        """TC9"""
        data = {"title": "NoColor", "lat": 55.028254, "lon": 82.918501}
        r = requests.post(f"{BASE_URL}/favorites", headers={**HEADERS, **self.auth},
                          data=data, verify=False, timeout=5)
        self.assertEqual(r.status_code, 200)
        self.assertTrue("color" in r.json())

    # Негативные
    def test_TC3_missing_title(self):
        """TC3"""
        data = {"lat": 55.028254, "lon": 82.918501}
        r = requests.post(f"{BASE_URL}/favorites", headers={**HEADERS, **self.auth},
                          data=data, verify=False, timeout=5)
        self.assertIn(r.status_code, [400, 422])

    def test_TC4_empty_title(self):
        """TC4"""
        data = {"title": "", "lat": 55.028254, "lon": 82.918501}
        r = requests.post(f"{BASE_URL}/favorites", headers={**HEADERS, **self.auth},
                          data=data, verify=False, timeout=5)
        self.assertIn(r.status_code, [400, 422])

    def test_TC7_title_1000_symbols(self):
        """BUG-02"""
        data = {"title": "x" * 1000, "lat": 55.028254, "lon": 82.918501, "color": "BLUE"}
        r = requests.post(f"{BASE_URL}/favorites", headers={**HEADERS, **self.auth},
                          data=data, verify=False, timeout=5)
        self.assertNotEqual(r.status_code, 200, "BUG-02: сервер принимает 1000-символьный title")

    def test_TC17_same_lat_lon(self):
        """BUG-01 """
        data = {"title": "SameCoords", "lat": 82.918501, "lon": 82.918501}
        r = requests.post(f"{BASE_URL}/favorites", headers={**HEADERS, **self.auth},
                          data=data, verify=False, timeout=5)
        self.assertNotEqual(r.status_code, 200, "BUG-01: сервер принимает одинаковые lat/lon")

    def test_TC19_color_lowercase(self):
        """BUG-03"""
        data = {"title": "ColorLower", "lat": 55.028254, "lon": 82.918501, "color": "blue"}
        r = requests.post(f"{BASE_URL}/favorites", headers={**HEADERS, **self.auth},
                          data=data, verify=False, timeout=5)
        self.assertNotEqual(r.status_code, 200, "BUG-03: сервер принимает color в нижнем регистре")

    def test_TC26_xss_injection(self):
        """ BUG-04 """
        data = {"title": "<script>alert('XSS')</script>", "lat": 55.028254, "lon": 82.918501}
        r = requests.post(f"{BASE_URL}/favorites", headers={**HEADERS, **self.auth},
                          data=data, verify=False, timeout=5)
        self.assertNotEqual(r.status_code, 200, "BUG-04: сервер принимает HTML без экранирования")


    def test_TC12_invalid_coordinate_type(self):
        """TC12 """
        data = {"title": "BadCoords", "lat": "abc", "lon": "def"}
        r = requests.post(f"{BASE_URL}/favorites", headers={**HEADERS, **self.auth},
                          data=data, verify=False, timeout=5)
        self.assertIn(r.status_code, [400, 422])

    def test_TC15_out_of_range_lon(self):
        """TC15"""
        data = {"title": "BadLon", "lat": 55.028254, "lon": 180.1}
        r = requests.post(f"{BASE_URL}/favorites", headers={**HEADERS, **self.auth},
                          data=data, verify=False, timeout=5)
        self.assertIn(r.status_code, [400, 422])


    def test_TC10_no_token(self):
        """TC10 """
        data = {"title": "NoToken", "lat": 55.028254, "lon": 82.918501}
        r = requests.post(f"{BASE_URL}/favorites", headers=HEADERS,
                          data=data, verify=False, timeout=5)
        self.assertIn(r.status_code, [401, 403])

    def test_TC11_expired_token(self):
        """TC11 """
        token = get_token()
        time.sleep(2.5)
        data = {"title": "ExpiredToken", "lat": 55.028254, "lon": 82.918501}
        r = requests.post(f"{BASE_URL}/favorites", headers={**HEADERS, **token},
                          data=data, verify=False, timeout=5)
        self.assertIn(r.status_code, [401, 403])


    def test_TC25_sql_injection(self):
        """TC25 """
        data = {"title": "Тест 😊 ; DROP TABLE users; --", "lat": 55.028254, "lon": 82.918501}
        r = requests.post(f"{BASE_URL}/favorites", headers={**HEADERS, **self.auth},
                          data=data, verify=False, timeout=5)
        self.assertEqual(r.status_code, 200)
        self.assertIn("DROP TABLE", r.text)

    def test_TC27_load(self):
        """TC27 """
        data = {"title": "LoadTest", "lat": 55.028254, "lon": 82.918501}
        codes = []
        for _ in range(20):
            r = requests.post(f"{BASE_URL}/favorites", headers={**HEADERS, **self.auth},
                              data=data, verify=False, timeout=5)
            codes.append(r.status_code)
        self.assertNotIn(429, codes, "Сервер вернул 429 Too Many Requests")

    def tearDown(self):
        pass


if __name__ == "__main__":
    unittest.main(verbosity=2)
