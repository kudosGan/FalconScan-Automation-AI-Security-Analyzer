import "./PlansPage.css";
import Plans from "../components/Plans";
import SiteHeader from "../components/SiteHeader";

/** Trial, Premium prices, the order form and the licence box. Opened from the header. */
export default function PlansPage() {
  return (
    <div className="plans-page">
      <SiteHeader />
      <Plans />
    </div>
  );
}
