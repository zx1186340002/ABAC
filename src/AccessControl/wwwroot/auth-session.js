window.authSession = {
    withLock: async (dotnet, method) => {
        if (!navigator.locks) throw new Error("Secure context and Web Locks are required.");
        return navigator.locks.request("access-control-session", () => dotnet.invokeMethodAsync(method));
    }
};
