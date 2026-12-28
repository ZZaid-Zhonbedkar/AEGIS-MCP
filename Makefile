.PHONY: build test demo clean
build:
	cargo build
	cmake -S sandbox -B build/sandbox -DCMAKE_BUILD_TYPE=Release
	cmake --build build/sandbox
	PYTHONPATH=sdk/python python3 -c "import aegis_sdk"
test:
	cargo test
	cmake -S sandbox -B build/sandbox -DCMAKE_BUILD_TYPE=Release
	cmake --build build/sandbox
	ctest --test-dir build/sandbox --output-on-failure
	PYTHONPATH=sdk/python python3 -m unittest discover -s sdk/python/tests -p 'test_*.py'
demo:
	python3 -c "from aegis_sdk import load_policy, validate_policy; p=load_policy('policies/aegis-policy.yaml'); validate_policy(p); print('Aegis policy: fail-closed gates active')"
clean:
	 cargo clean
	rm -rf build/sandbox

