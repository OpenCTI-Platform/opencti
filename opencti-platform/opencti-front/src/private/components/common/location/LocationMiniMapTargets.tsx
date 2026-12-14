import { useMemo } from 'react';
import CityOrange from '../../../../static/images/map/city_orange.png';
import GeoMap, { Coordinates, type MapCountry, type MapMarker } from './GeoMap';
import { isValidCoordinates } from '../../../../utils/position.utils';
import { mapGradient, mapLevelColor } from '../../../../utils/chartPalettes';
import { useWidgetGradient } from '../../../../utils/hooks/useWidgetValueColors';

interface City {
  id?: string;
  latitude?: number | null;
  longitude?: number | null;
}

interface Country {
  x_opencti_aliases?: readonly (string | null | undefined)[] | null;
  level?: number;
}

interface LocationMiniMapTargetsProps {
  title?: string;
  zoom: number;
  center?: { latitude?: number | null; longitude?: number | null };
  countries?: Country[];
  cities?: (City | null | undefined)[];
}

const LocationMiniMapTargets = ({ title, zoom, center, countries = [], cities }: LocationMiniMapTargetsProps) => {
  // TAS-1466 US.5: the gradient of the widget, else of the dashboard, else today's Default; the levels are unchanged
  const gradient = useWidgetGradient();
  const gradientKey = JSON.stringify(gradient ?? null);
  const coloredCountries: MapCountry[] = useMemo(() => {
    const threatColors = mapGradient(gradient);
    return countries.map((c) => ({
      x_opencti_aliases: c.x_opencti_aliases,
      color: mapLevelColor(c.level, threatColors),
    }));
  }, [countries, gradientKey]);

  const markers: MapMarker[] = useMemo(() => (
    (cities ?? [])
      .filter((c): c is Coordinates => isValidCoordinates(c))
      .map((coordinates) => ({ position: coordinates, iconUrl: CityOrange }))
  ), [cities]);

  return (
    <GeoMap
      title={title}
      zoom={zoom}
      center={center}
      countries={coloredCountries}
      markers={markers}
    />
  );
};

export default LocationMiniMapTargets;
