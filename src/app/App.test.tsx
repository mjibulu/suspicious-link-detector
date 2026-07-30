import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";
import { App } from "./App";

describe("Suspicious Link Detector", () => {
  it("reveals credentials, destination, port, and a nested redirect locally", async () => {
    const user = userEvent.setup();
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    render(<App />);

    await user.type(
      screen.getByRole("textbox", { name: "Link or hostname" }),
      "https://trusted.example@198.51.100.8:8443/login?redirect=https%3A%2F%2Fexample.net%2Fsignin",
    );

    expect(screen.getByText("High caution")).toBeInTheDocument();
    expect(screen.getByText("198.51.100.8")).toBeInTheDocument();
    expect(screen.getByText("Credentials before the hostname")).toBeInTheDocument();
    expect(screen.getByText("Unusual network port")).toBeInTheDocument();
    expect(screen.getByText("Possible nested destinations")).toBeInTheDocument();
    expect(screen.getByText("https://example.net/signin")).toBeInTheDocument();
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("accepts a hostname without a scheme and can clear it", async () => {
    const user = userEvent.setup();
    render(<App />);

    await user.type(
      screen.getByRole("textbox", { name: "Link or hostname" }),
      "example.com",
    );
    expect(screen.getByText("No obvious flags")).toBeInTheDocument();
    expect(
      screen.getByText("HTTPS assumed because no scheme was entered"),
    ).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Clear" }));
    expect(screen.getByText("Read a hostname from right to left")).toBeInTheDocument();
  });
});
