import os
import runpy
import unittest
from unittest.mock import patch

import run


class LauncherPorts(unittest.TestCase):
    def test_first_port(self):
        with patch.object(run, "is_port_in_use", return_value=False):
            self.assertEqual(run.find_available_port(), 8000)

    def test_fallback(self):
        with patch.object(run, "is_port_in_use", side_effect=[True, False]):
            self.assertEqual(run.find_available_port(), 8001)

    def test_all_busy(self):
        with patch.object(run, "is_port_in_use", return_value=True):
            with self.assertRaisesRegex(RuntimeError, "No free port"):
                run.find_available_port()

    def test_upper_limit(self):
        with patch.object(run, "is_port_in_use", return_value=True) as check:
            with self.assertRaises(RuntimeError):
                run.find_available_port(65535)
            check.assert_called_once_with(65535, "127.0.0.1")

    def test_instance_limit(self):
        with patch.object(run, "is_port_in_use", return_value=False) as check:
            self.assertIsNone(run.find_running_instance(65535))
            check.assert_called_once_with(65535, "127.0.0.1")

    def test_invalid_settings(self):
        for value in ("abc", "", "-1", "0", "65536"):
            with self.subTest(value=value), patch.dict(os.environ, SWA_PORT=value):
                with patch("core.env_loader.load_env_file"), patch("uvicorn.run") as launch:
                    with self.assertRaisesRegex(SystemExit, "SWA_PORT"):
                        runpy.run_path(run.__file__, run_name="__main__")
                    launch.assert_not_called()
