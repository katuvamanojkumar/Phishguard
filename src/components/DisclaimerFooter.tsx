export function DisclaimerFooter() {
  return (
    <footer className="mt-16 border-t border-[#E2E8F0] bg-[#FFFFFF]">
      <div className="mx-auto max-w-[1160px] px-4 sm:px-6 lg:px-8 py-6">
        <p className="text-xs leading-relaxed text-[#475569] max-w-[85ch]">
          PhishGuard is a heuristic educational tool for awareness purposes only. It does not
          perform live domain/certificate verification and is not a substitute for enterprise
          security software. Always verify suspicious communications directly with the organization
          through official channels.
        </p>
      </div>
    </footer>
  );
}
