import { EmptyState } from '../components/StateViews';
import { Link } from '../state/router';
import { usePageTitle } from '../state/useAsync';

export function NotFoundPage() {
  usePageTitle('Page not found');
  return (
    <div className="page">
      <EmptyState title="Page not found" action={<Link to="/" className="btn">Go to the dashboard</Link>}>
        There is nothing at this address.
      </EmptyState>
    </div>
  );
}
