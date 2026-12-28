import { describe, expect, it } from "vitest";
import { compareVersions, fixedIn, isAffected, parsePurl } from "../src/versions.js";

describe("versions", () => {
  it("orders versions like semver, with pre-releases before releases", () => {
    const sorted = ["1.10.0", "1.2.0", "1.2.0-rc.1", "1.2.0-beta", "v1.0.0", "2.0", "1.2"].sort(compareVersions);
    expect(sorted).toEqual(["v1.0.0", "1.2.0-beta", "1.2.0-rc.1", "1.2.0", "1.2", "1.10.0", "2.0"]);
    expect(compareVersions("1.2", "1.2.0")).toBe(0);
    expect(compareVersions("4.17.21", "4.17.3")).toBe(1);
  });

  it("evaluates OSV ranges", () => {
    const ranges = [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.21" }] }];
    expect(isAffected("4.17.20", ranges, [])).toBe(true);
    expect(isAffected("4.17.21", ranges, [])).toBe(false);
    expect(isAffected("1.0.0", [{ type: "SEMVER", events: [{ introduced: "1.0.0" }, { last_affected: "1.0.5" }] }], [])).toBe(true);
    expect(isAffected("1.0.6", [{ type: "SEMVER", events: [{ introduced: "1.0.0" }, { last_affected: "1.0.5" }] }], [])).toBe(false);
    expect(isAffected("3.0.0", [{ type: "ECOSYSTEM", events: [{ introduced: "2.0" }] }], [])).toBe(true);
    // Two windows in one range.
    const two = [{ type: "SEMVER", events: [{ introduced: "1.0.0" }, { fixed: "1.1.0" }, { introduced: "2.0.0" }, { fixed: "2.0.3" }] }];
    expect([isAffected("1.0.5", two, []), isAffected("1.5.0", two, []), isAffected("2.0.1", two, [])]).toEqual([true, false, true]);
    expect(isAffected("1.0.0", [{ type: "GIT", events: [{ introduced: "abc" }] }], [])).toBe("unknown");
    expect(isAffected("9.9.9", [], ["9.9.9"])).toBe(true);
    expect(fixedIn("2.0.1", two)).toBe("2.0.3");
  });

  it("parses purls into OSV ecosystems", () => {
    expect(parsePurl("pkg:npm/%40babel/core@7.0.0")).toEqual({ ecosystem: "npm", name: "@babel/core", version: "7.0.0" });
    expect(parsePurl("pkg:pypi/Django_REST@1.0")).toEqual({ ecosystem: "PyPI", name: "django-rest", version: "1.0" });
    expect(parsePurl("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1")).toEqual({ ecosystem: "Maven", name: "org.apache.logging.log4j:log4j-core", version: "2.14.1" });
    expect(parsePurl("pkg:golang/github.com/gin-gonic/gin")).toEqual({ ecosystem: "Go", name: "github.com/gin-gonic/gin", version: undefined });
    expect(parsePurl("pkg:unknown/x")).toBeNull();
    expect(parsePurl("lodash")).toBeNull();
  });
});
